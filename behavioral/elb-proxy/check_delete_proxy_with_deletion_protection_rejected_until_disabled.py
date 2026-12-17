"""delete-proxy-with-deletion-protection-rejected-until-disabled."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-proxy-with-deletion-protection-rejected-until-disabled"
GROUP = "deletion-protection"
SERVICES = ["elb-proxy"]

_ACTIVE_BUDGET_S = 1500
_DRAIN_BUDGET_S = 600
_PROTECT = "deletion_protection.enabled"

# One listener on a fixed port with a local reply; nothing outside the proxy is referenced.
_ENVOY_YAML = b"""static_resources:
  listeners:
  - name: guarded
    address:
      socket_address:
        address: 0.0.0.0
        port_value: 7000
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: guarded
          route_config:
            name: local
            virtual_hosts:
            - name: catchall
              domains: ["*"]
              routes:
              - match:
                  prefix: "/"
                direct_response:
                  status: 503
          http_filters:
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
"""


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _deadline(ctx, want_s: float, reserve_s: float) -> float:
    left = ctx.time_left()
    span = want_s if left is None else max(30.0, min(want_s, left - reserve_s))
    return time.monotonic() + span


def _status(ep, arn: str) -> str | None:
    """The proxy's status code, or None once GetProxy no longer finds it."""
    try:
        return ep.get_proxy(proxyIdentifier=arn)["status"]["code"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _until_status(ctx, ep, arn: str, want: str | None, budget_s: float, reserve_s: float):
    end = _deadline(ctx, budget_s, reserve_s)
    pause = 2.0
    while True:
        now = _status(ep, arn)
        if now == want:
            return
        if now in ("create-failed", "action-required"):
            raise AssertionError(f"proxy went to {now!r} while waiting for {want!r}")
        if time.monotonic() > end:
            raise AssertionError(f"proxy still {now!r}; expected {want!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _protection(ep, arn: str) -> dict:
    attrs = ep.get_proxy_attributes(proxyIdentifier=arn)["attributes"]
    found = [a for a in attrs if a["key"] == _PROTECT]
    assert len(found) == 1, f"GetProxyAttributes listed {_PROTECT} {len(found)} time(s): {attrs!r}"
    return found[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteProxy on a proxy created with deletion protection is refused with
    OperationNotPermittedException and the proxy stays active; once the attribute is set to false
    the identical DeleteProxy succeeds and the proxy reads ResourceNotFoundException.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/elbproxy/delete-proxy.html
    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/elbproxy/proxy-attributes.html
    """
    ep = ctx.client("elb-proxy")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-pxd-")
    owner = [{"Key": "sim2real", "Value": CHECK}]
    proxy_held = {"held": False}

    def _require_released() -> None:
        if proxy_held["held"]:
            raise AssertionError("the proxy is not confirmed deleted; its network stays in place")

    version_items = ep.list_proxy_versions(type="envoy")["items"]
    offered = [v["version"] for v in version_items]
    assert offered, f"ListProxyVersions returned no envoy versions: {version_items!r}"
    version = max(offered, key=lambda v: [int(n) for n in v.split(".")])

    role_arn = iam.create_role(
        RoleName=label,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "elasticloadbalancing.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=owner,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=label), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(label)}", role_arn), (
        f"CreateRole returned a role ARN of an unexpected form: {role_arn!r}"
    )
    iam.put_role_policy(
        RoleName=label,
        PolicyName="proxy-logging",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "logs:CreateLogGroup",
                            "logs:CreateLogStream",
                            "logs:PutLogEvents",
                        ],
                        "Resource": [
                            "arn:*:logs:*:*:log-group:/aws/elb-proxy/*",
                            "arn:*:logs:*:*:log-group:/aws/elb-proxy/*:log-stream:*",
                        ],
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=label, PolicyName="proxy-logging"),
            "NoSuchEntity",
        )
    )

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "zone-type", "Values": ["availability-zone"]},
                {"Name": "state", "Values": ["available"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"two available zones are needed, the Region has {zones!r}"

    vpc = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": owner}],
    )["Vpc"]["VpcId"]

    def _drop_vpc() -> None:
        _require_released()
        ec2.delete_vpc(VpcId=vpc)

    ctx.on_cleanup(_teardown(_drop_vpc, "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned an unexpected VpcId {vpc!r}"
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 30})

    subnets = []
    for octet, zone in ((10, zones[0]), (20, zones[1])):
        subnet = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.71.{octet}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": owner}],
        )["Subnet"]["SubnetId"]

        def _drop_subnet(subnet=subnet) -> None:
            _require_released()
            ec2.delete_subnet(SubnetId=subnet)

        ctx.on_cleanup(_teardown(_drop_subnet, "InvalidSubnetID.NotFound"))
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), (
            f"CreateSubnet returned an unexpected SubnetId {subnet!r}"
        )
        subnets.append(subnet)

    group = ec2.create_security_group(
        GroupName=label,
        Description="sim2real guarded proxy",
        VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": owner}],
    )["GroupId"]

    def _drop_group() -> None:
        _require_released()
        ec2.delete_security_group(GroupId=group)

    ctx.on_cleanup(_teardown(_drop_group, "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group), (
        f"CreateSecurityGroup returned an unexpected GroupId {group!r}"
    )

    made: dict = {}

    def _release_proxy() -> None:
        arn = made.get("arn")
        if arn is None:
            matches = [p["arn"] for p in ep.list_proxies()["items"] if p.get("name") == label]
            if not matches:
                proxy_held["held"] = False
                return
            arn = matches[0]
        if _status(ep, arn) is not None:
            ep.update_proxy_attributes(
                proxyIdentifier=arn, attributes=[{"key": _PROTECT, "value": "false"}]
            )
            try:
                ep.delete_proxy(proxyIdentifier=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            _until_status(ctx, ep, arn, None, _DRAIN_BUDGET_S, 30.0)
        end = _deadline(ctx, _DRAIN_BUDGET_S, 30.0)
        while True:
            left_enis = ec2.describe_network_interfaces(
                Filters=[{"Name": "vpc-id", "Values": [vpc]}]
            )["NetworkInterfaces"]
            if not left_enis:
                break
            if time.monotonic() > end:
                raise AssertionError(f"{len(left_enis)} interface(s) remain in the proxy's VPC")
            time.sleep(5)  # poll-interval: interfaces detach after the proxy is removed
        proxy_held["held"] = False

    # IAM propagation exposes no condition to poll: a new role is not yet assumable at once.
    time.sleep(10)  # fixed-wait: role propagation before the service assumes it
    proxy_held["held"] = True
    ctx.on_cleanup(_release_proxy)
    created = ep.create_proxy(
        name=label,
        type="envoy",
        proxyVersion=version,
        roleArn=role_arn,
        configuration={"configurationFile": {"configurationBytes": _ENVOY_YAML}},
        networkConfiguration={
            "ipConfiguration": {
                "ipAddressingConfiguration": {
                    "ipv4Addressability": "internal",
                    "ipv6Addressability": "off",
                }
            },
            "vpcConfiguration": {
                "subnets": [{"subnetId": s} for s in subnets],
                "securityGroups": [{"securityGroupId": group}],
            },
        },
        attributes=[{"key": _PROTECT, "value": "true"}],
        tags={"sim2real": CHECK},
    )
    arn = created["arn"]
    made["arn"] = arn
    shape = (
        rf"arn:[a-z-]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        rf"proxy/{re.escape(label)}:[a-zA-Z0-9]+"
    )
    assert re.fullmatch(shape, arn), f"CreateProxy returned an ARN of an unexpected form: {arn!r}"

    _until_status(ctx, ep, arn, "active", _ACTIVE_BUDGET_S, 300.0)
    guard = _protection(ep, arn)
    assert (guard["value"], guard.get("defaultValue")) == ("true", "false"), (
        f"{_PROTECT} reads {guard!r}, expected value 'true' over default 'false'"
    )

    code, msg = _refusal(lambda: ep.delete_proxy(proxyIdentifier=arn))
    assert (code, msg) == ("OperationNotPermittedException", f"Proxy {label} has deletion protection enabled and cannot be deleted."), (
        f"deleting a protected proxy gave {code!r} {msg!r}"
    )
    after = _status(ep, arn)
    assert after == "active", f"the refused delete left the proxy {after!r}, not 'active'"

    updated = ep.update_proxy_attributes(
        proxyIdentifier=arn, attributes=[{"key": _PROTECT, "value": "false"}]
    )["attributes"]
    echoed = [a["value"] for a in updated if a["key"] == _PROTECT]
    assert echoed == ["false"], f"UpdateProxyAttributes echoed {_PROTECT} as {echoed!r}"
    reread = _protection(ep, arn)
    assert reread["value"] == "false", f"GetProxyAttributes still reads {reread!r}"

    removed = ep.delete_proxy(proxyIdentifier=arn)
    assert removed["arn"] == arn, "DeleteProxy answered for a different proxy"
    _until_status(ctx, ep, arn, None, _ACTIVE_BUDGET_S, 120.0)
    gone_code, gone_msg = _refusal(lambda: ep.get_proxy(proxyIdentifier=arn))
    assert (gone_code, gone_msg) == ("ResourceNotFoundException", f"Proxy not found: {arn}"), (
        f"reading the deleted proxy gave {gone_code!r} {gone_msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
