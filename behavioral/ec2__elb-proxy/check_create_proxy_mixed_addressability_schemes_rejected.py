"""create-proxy-mixed-addressability-schemes-rejected."""
from __future__ import annotations

import ipaddress
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-proxy-mixed-addressability-schemes-rejected"
GROUP = "proxy-addressing"
SERVICES = ["ec2", "elb-proxy"]

_LISTENER_CONFIG = b"""static_resources:
  listeners:
  - name: probe_listener
    address:
      socket_address:
        address: "::"
        ipv4_compat: true
        port_value: 8080
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: probe
          route_config:
            virtual_hosts:
            - name: all
              domains: ["*"]
              routes:
              - match: {prefix: "/"}
                direct_response: {status: 204}
          http_filters:
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ok, what, budget_s, ceiling=2.0):
    """Re-read until ``ok(value)``, backing off from 1 s to ``ceiling``; raise on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, ceiling)


def _dualstack_vpc(ctx, ec2, name):
    """A VPC with an Amazon IPv6 block and two dual-stack subnets in two zones, plus a group."""
    tagged = lambda kind: [  # noqa: E731
        {"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                        {"Key": "sim2real", "Value": CHECK}]}
    ]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16", AmazonProvidedIpv6CidrBlock=True, TagSpecifications=tagged("vpc")
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    vpc = _until(
        lambda: ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0],
        lambda v: v["State"] == "available" and any(
            a["Ipv6CidrBlockState"]["State"] == "associated"
            for a in v.get("Ipv6CidrBlockAssociationSet", [])
        ),
        "the VPC with an associated IPv6 block",
        120,
    )
    block = next(
        a["Ipv6CidrBlock"] for a in vpc["Ipv6CidrBlockAssociationSet"]
        if a["Ipv6CidrBlockState"]["State"] == "associated"
    )
    sixty_fours = ipaddress.ip_network(block).subnets(new_prefix=64)

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the region lists {len(zones)} available zones; two are needed"
    subnet_ids = []
    for index, zone in enumerate(zones[:2]):
        next(sixty_fours)
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            AvailabilityZone=zone,
            CidrBlock=f"10.61.{index + 1}.0/24",
            Ipv6CidrBlock=str(next(sixty_fours)),
            TagSpecifications=tagged("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        subnet_ids.append(subnet_id)

    group_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real proxy group, VPC-internal listener only",
        VpcId=vpc_id,
        TagSpecifications=tagged("security-group"),
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")
    )
    return vpc_id, subnet_ids, group_id


def _proxy_role(ctx, iam, name):
    """A role the proxy service may assume, allowed only to write its own log group."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "elasticloadbalancing.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    logs_only = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [
                f"arn:*:logs:{ctx.region}:{ctx.account}:log-group:/aws/elb-proxy/{name}",
                f"arn:*:logs:{ctx.region}:{ctx.account}:log-group:/aws/elb-proxy/{name}:*",
            ],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="proxy-logs", PolicyDocument=json.dumps(logs_only))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="proxy-logs"),
                  "NoSuchEntity")
    )
    return arn


def _vpc_interfaces(ec2, vpc_id):
    """Ids of every network interface in the VPC, all pages."""
    ids = []
    for page in ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ):
        ids.extend(e["NetworkInterfaceId"] for e in page["NetworkInterfaces"])
    return ids


def _status_of(proxy, arn):
    """The proxy's status code, or ``gone`` once GetProxy no longer finds it."""
    try:
        return proxy.get_proxy(proxyIdentifier=arn)["status"]["code"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "gone"
        raise


def _settle_and_delete(proxy, ec2, arn, vpc_id, budget_s):
    """Let the proxy leave provisioning, delete it, and wait until its interfaces leave the VPC."""
    # poll-interval: a proxy provisions and deletes over minutes
    _until(lambda: _status_of(proxy, arn), lambda s: s in ("active", "create-failed", "gone"),
           "the proxy out of provisioning", budget_s, ceiling=10.0)
    try:
        proxy.delete_proxy(proxyIdentifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _status_of(proxy, arn), lambda s: s in ("gone", "deleted"),
           "the proxy deleted", budget_s, ceiling=10.0)
    _until(lambda: _vpc_interfaces(ec2, vpc_id), lambda ids: not ids,
           "the proxy's interfaces released", budget_s, ceiling=10.0)


def _drop_log_group(logs, group, budget_s=120.0):
    """Delete the proxy's log group if it exists, until two reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    misses = 0
    while misses < 2:
        listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in listed):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 2:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {group} still listed after {budget_s}s")
            time.sleep(2.0)


def _owned_names(proxy):
    """Every proxy name the account lists, all pages."""
    names, token = set(), None
    while True:
        page = proxy.list_proxies(**({"nextToken": token} if token else {}))
        names.update(p["name"] for p in page["items"])
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateProxy refuses an IPv4 and IPv6 addressability pair that mixes internet-facing with
    internal, in either order, and no proxy of that name comes into existence; the same request
    with internal for both is accepted and the proxy becomes active.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/elbproxy/how-proxies-work.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    proxy = ctx.client("elb-proxy")
    name = ctx.unique_name("sim2real-xsvc-")
    left = ctx.time_left()
    left = 1500.0 if left is None else left

    vpc_id, subnet_ids, group_id = _dualstack_vpc(ctx, ec2, name)
    role_arn = _proxy_role(ctx, iam, name)

    versions = proxy.list_proxy_versions(type="envoy")["items"]
    assert versions and all(v["type"] == "envoy" for v in versions), (
        f"ListProxyVersions answered {versions!r}"
    )
    version = versions[0]["version"]
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/elb-proxy/{name}"))

    def request(ipv4, ipv6):
        return dict(
            name=name,
            type="envoy",
            proxyVersion=version,
            roleArn=role_arn,
            configuration={"configurationFile": {"configurationBytes": _LISTENER_CONFIG}},
            networkConfiguration={
                "ipConfiguration": {"ipAddressingConfiguration": {
                    "ipv4Addressability": ipv4, "ipv6Addressability": ipv6}},
                "vpcConfiguration": {
                    "subnets": [{"subnetId": s} for s in subnet_ids],
                    "securityGroups": [{"securityGroupId": group_id}],
                },
            },
            attributes=[{"key": "deletion_protection.enabled", "value": "false"}],
            tags={"sim2real": CHECK},
        )

    def create(ipv4, ipv6):
        # A role created moments ago can read as unpassable until IAM propagates it.
        for attempt in range(8):
            answer = attempt_create(ipv4, ipv6)
            if answer[0] != "AccessDeniedException" or "iam:PassRole" not in answer[1]:
                return answer
            time.sleep(min(2 * 2**attempt, 20))
        return answer

    def attempt_create(ipv4, ipv6):
        try:
            made = proxy.create_proxy(**request(ipv4, ipv6))
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        ctx.on_cleanup(
            lambda a=made["arn"]: _settle_and_delete(proxy, ec2, a, vpc_id, 900)
        )
        raise AssertionError(f"CreateProxy accepted IPv4 {ipv4!r} with IPv6 {ipv6!r}: {made!r}")

    public_v4 = create("internet-facing", "internal")
    public_v6 = create("internal", "internet-facing")
    assert public_v4 == (
        "ValidationException",
        "IP addressing configuration is invalid. "
        "IPv4 Addressability: internet-facing, IPv6 Addressability: internal",
    ), f"internet-facing IPv4 with internal IPv6 answered {public_v4!r}"
    assert public_v6 == (
        "ValidationException",
        "IP addressing configuration is invalid. "
        "IPv4 Addressability: internal, IPv6 Addressability: internet-facing",
    ), f"internal IPv4 with internet-facing IPv6 answered {public_v6!r}"

    names = _owned_names(proxy)
    assert name not in names, f"a proxy named {name!r} exists after both refusals"

    # The legal neighbour: the identical request with internal on both families is accepted.
    arn = proxy.create_proxy(**request("internal", "internal"))["arn"]
    ctx.on_cleanup(lambda: _settle_and_delete(proxy, ec2, arn, vpc_id, 900))
    # poll-interval: a proxy provisions over minutes
    settled = _until(
        lambda: proxy.get_proxy(proxyIdentifier=arn),
        lambda p: p["status"]["code"] in ("active", "create-failed"),
        "the internal proxy provisioned",
        max(60.0, min(1200.0, left - 600)),
        ceiling=10.0,
    )
    assert settled["status"]["code"] == "active", (
        f"the internal proxy ended {settled['status']['code']!r}: {settled['status']['reasons']!r}"
    )
    pair = settled["networkConfiguration"]["ipConfiguration"]["ipAddressingConfiguration"]
    assert pair == {"ipv4Addressability": "internal", "ipv6Addressability": "internal"}, (
        f"GetProxy reports addressing {pair!r} for the internal proxy"
    )
    _settle_and_delete(proxy, ec2, arn, vpc_id, 900)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
