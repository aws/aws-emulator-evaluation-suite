"""internal-proxy-lifecycle-lists-while-active-and-reads-gone-after-delete."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "internal-proxy-lifecycle-lists-while-active-and-reads-gone-after-delete"
GROUP = "lifecycle"
SERVICES = ["elb-proxy"]

_PROVISION_BUDGET_S = 1500
_TEARDOWN_WAIT_S = 600

# A bootstrap with one static listener that answers every request itself.
_BOOTSTRAP = b"""static_resources:
  listeners:
  - name: front
    address:
      socket_address:
        address: 0.0.0.0
        port_value: 8080
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: front
          route_config:
            name: fixed
            virtual_hosts:
            - name: any
              domains: ["*"]
              routes:
              - match:
                  prefix: "/"
                direct_response:
                  status: 200
                  body:
                    inline_string: "up"
          http_filters:
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "elasticloadbalancing.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_LOG_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [
                "arn:*:logs:*:*:log-group:/aws/elb-proxy/*",
                "arn:*:logs:*:*:log-group:/aws/elb-proxy/*:log-stream:*",
            ],
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _cap(ctx, wanted_s: float, margin_s: float = 120.0) -> float:
    left = ctx.time_left()
    return wanted_s if left is None else max(30.0, min(wanted_s, left - margin_s))


def _listed(ep, arn: str):
    """The ListProxies item for ``arn`` across every page, or None."""
    token = None
    while True:
        page = ep.list_proxies(**({"nextToken": token} if token else {}))
        for item in page["items"]:
            if item.get("arn") == arn:
                return item
        token = page.get("nextToken")
        if not token:
            return None


def _wait_active(ctx, ep, arn: str) -> dict:
    deadline = time.monotonic() + _cap(ctx, _PROVISION_BUDGET_S)
    pause = 2.0
    while True:
        got = ep.get_proxy(proxyIdentifier=arn)
        code = got["status"]["code"]
        if code == "active":
            return got
        if code != "create-in-progress":
            raise AssertionError(f"proxy reached {code!r} instead of 'active': {got['status']!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"proxy still {code!r} when the wait ran out")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _wait_gone(ctx, ep, arn: str, budget_s: float) -> tuple[str, str]:
    """Poll GetProxy until it is refused, returning that refusal."""
    deadline = time.monotonic() + _cap(ctx, budget_s, margin_s=30.0)
    pause = 2.0
    while True:
        try:
            got = ep.get_proxy(proxyIdentifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"proxy still reads {got['status']['code']!r} after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _wait_no_enis(ctx, ec2, vpc_id: str) -> None:
    deadline = time.monotonic() + _cap(ctx, _TEARDOWN_WAIT_S, margin_s=30.0)
    while True:
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )["NetworkInterfaces"]
        if not enis:
            return
        if time.monotonic() > deadline:
            states = sorted({e.get("Status", "?") for e in enis})
            raise AssertionError(
                f"{len(enis)} network interface(s) still in the proxy's VPC ({states}); "
                "the network is left in place"
            )
        time.sleep(5)  # poll-interval: interfaces detach after the proxy is gone


def _two_zones(ec2) -> list[str]:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the Region offers fewer than two available zones: {zones!r}"
    return zones[:2]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An internal proxy reaches active echoing its settings and the hash of its configuration,
    is listed while it exists, and after DeleteProxy reads ResourceNotFoundException and is unlisted.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/elbproxy/create-proxy.html
    """
    ep = ctx.client("elb-proxy")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-px-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    state = {"proxy_gone": True}

    versions = [
        v["version"] for v in ep.list_proxy_versions(type="envoy")["items"] if v.get("type") == "envoy"
    ]
    assert versions, f"ListProxyVersions offered no envoy version: {versions!r}"
    version = sorted(versions, key=lambda v: tuple(int(p) for p in v.split(".")))[-1]

    def _network_guard() -> None:
        if not state["proxy_gone"]:
            raise AssertionError("the proxy is not confirmed gone; its network is left in place")

    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=tag
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", role["Arn"]), (
        f"CreateRole returned a role ARN of the wrong form: {role['Arn']!r}"
    )
    iam.put_role_policy(RoleName=name, PolicyName="logs", PolicyDocument=json.dumps(_LOG_POLICY))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="logs"), "NoSuchEntity")
    )

    vpc_id = ec2.create_vpc(
        CidrBlock="10.68.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": name}, *tag]}],
    )["Vpc"]["VpcId"]

    def _delete_vpc() -> None:
        _network_guard()
        ec2.delete_vpc(VpcId=vpc_id)

    ctx.on_cleanup(_teardown(_delete_vpc, "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30})

    subnet_ids = []
    zones = _two_zones(ec2)
    for i, zone in enumerate(zones):
        sid = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.68.{i}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]

        def _delete_subnet(sid=sid) -> None:
            _network_guard()
            ec2.delete_subnet(SubnetId=sid)

        ctx.on_cleanup(_teardown(_delete_subnet, "InvalidSubnetID.NotFound"))
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sid), f"CreateSubnet returned SubnetId {sid!r}"
        subnet_ids.append(sid)

    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real proxy group",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]

    def _delete_sg() -> None:
        _network_guard()
        ec2.delete_security_group(GroupId=sg_id)

    ctx.on_cleanup(_teardown(_delete_sg, "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg_id), f"CreateSecurityGroup returned GroupId {sg_id!r}"

    created: dict = {}

    def _delete_proxy() -> None:
        arn = created.get("arn")
        if arn is None:
            listed = [
                p for page in [ep.list_proxies()] for p in page["items"] if p.get("name") == name
            ]
            if not listed:
                state["proxy_gone"] = True
                return
            arn = listed[0]["arn"]
        try:
            ep.delete_proxy(proxyIdentifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _wait_gone(ctx, ep, arn, _TEARDOWN_WAIT_S)
        _wait_no_enis(ctx, ec2, vpc_id)
        state["proxy_gone"] = True

    # IAM propagation exposes no condition to poll; the create is retried on the role refusal.
    time.sleep(10)  # fixed-wait: a new role is not yet assumable by the service
    state["proxy_gone"] = False
    ctx.on_cleanup(_delete_proxy)
    request = dict(
        name=name,
        type="envoy",
        proxyVersion=version,
        roleArn=role["Arn"],
        configuration={"configurationFile": {"configurationBytes": _BOOTSTRAP}},
        networkConfiguration={
            "ipConfiguration": {
                "ipAddressingConfiguration": {
                    "ipv4Addressability": "internal",
                    "ipv6Addressability": "off",
                }
            },
            "vpcConfiguration": {
                "subnets": [{"subnetId": s} for s in subnet_ids],
                "securityGroups": [{"securityGroupId": sg_id}],
            },
        },
        tags={"sim2real": CHECK},
    )
    out = None
    for attempt in range(8):
        try:
            out = ep.create_proxy(**request)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or "role" not in str(
                exc.response["Error"].get("Message", "")
            ).lower() or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    created["arn"] = out["arn"]
    arn = out["arn"]
    arn_re = (
        rf"arn:[a-z-]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        rf"proxy/{re.escape(name)}:[a-zA-Z0-9]+"
    )
    assert re.fullmatch(arn_re, arn), f"CreateProxy returned an ARN of the wrong form: {arn!r}"
    assert out["name"] == name, f"CreateProxy echoed name {out['name']!r}"

    got = _wait_active(ctx, ep, arn)
    digest = hashlib.sha256(_BOOTSTRAP).hexdigest()
    assert got["arn"] == arn, "GetProxy answered for a different proxy"
    assert (got["name"], got["type"], got["proxyVersion"]) == (name, "envoy", version), (
        f"GetProxy read {(got['name'], got['type'], got['proxyVersion'])!r}"
    )
    assert got["roleArn"] == role["Arn"], "GetProxy did not echo the role the proxy was given"
    addressing = got["networkConfiguration"]["ipConfiguration"]["ipAddressingConfiguration"]
    assert addressing == {"ipv4Addressability": "internal", "ipv6Addressability": "off"}, (
        f"GetProxy read addressing {addressing!r}"
    )
    vpc_cfg = got["networkConfiguration"]["vpcConfiguration"]
    assert vpc_cfg["vpcId"] == vpc_id, "GetProxy placed the proxy in another VPC"
    placed = {(z["subnetId"], z.get("zoneName")) for z in vpc_cfg["availabilityZones"]}
    assert placed == set(zip(subnet_ids, zones)), (
        f"GetProxy read {len(placed)} subnet placement(s) that differ from the two it was given"
    )
    assert [g["securityGroupId"] for g in vpc_cfg["securityGroups"]] == [sg_id], (
        "GetProxy did not echo the one security group it was given"
    )
    meta = got["configurationMetadata"]
    assert meta["configFileHash"] == digest, (
        f"configFileHash {meta['configFileHash']!r} is not the SHA-256 {digest!r} of the file sent"
    )
    assert "configArchiveHash" not in meta, f"a proxy with no archive reports {meta!r}"
    dns = got["dnsName"]
    labels = dns.split(".") if isinstance(dns, str) else []
    proxy_id = arn.rsplit(":", 1)[1]
    assert labels and labels[0] == f"internal-{name}-{proxy_id}", (
        f"an internal proxy's DNS name should start with internal-<name>-<id>, got {dns!r}"
    )
    assert ctx.region in labels, f"the proxy's DNS name {dns!r} carries no {ctx.region!r} label"
    assert "customerKmsKeyArn" not in got, "a proxy created without a key reports one"

    item = _listed(ep, arn)
    assert item is not None, "ListProxies does not list the active proxy"
    assert (item["name"], item["type"], item["vpcId"], item["dnsName"]) == (
        name, "envoy", vpc_id, dns
    ), f"ListProxies item disagrees with GetProxy: {item!r}"
    assert item["status"]["code"] == "active", f"ListProxies reads {item['status']!r}"

    deleted = ep.delete_proxy(proxyIdentifier=arn)
    assert (deleted["arn"], deleted["name"]) == (arn, name), "DeleteProxy echoed another proxy"

    code, msg = _wait_gone(ctx, ep, arn, _PROVISION_BUDGET_S)
    assert (code, msg) == ("ResourceNotFoundException", f"Proxy not found: {arn}"), (
        f"reading the deleted proxy gave {code!r} {msg!r}"
    )
    assert _listed(ep, arn) is None, "ListProxies still lists the deleted proxy"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
