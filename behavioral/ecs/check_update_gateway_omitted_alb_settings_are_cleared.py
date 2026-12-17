"""update-gateway-omitted-alb-settings-are-cleared."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-gateway-omitted-alb-settings-are-cleared"
GROUP = "gateway"
SERVICES = ["ecs", "iam"]

# The gateway fronts no service, so it provisions no load balancer and its role only reads the network.
_ROLE_ACTIONS = [
    "ec2:DescribeVpcs",
    "ec2:DescribeSubnets",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeRouteTables",
    "elasticloadbalancing:DescribeLoadBalancers",
    "elasticloadbalancing:DescribeListeners",
]
_HEADER = {"name": "x-preview-lane", "values": ["candidate"]}


def _unless_gone(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _wait_cap(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(20.0, min(cap, left - 30.0))


def _settled(ctx, ecs, arn: str) -> dict:
    """DescribeGateway once the gateway is no longer UPDATE_IN_PROGRESS."""
    stop = time.monotonic() + _wait_cap(ctx, 300.0)
    pause = 1.0
    while True:
        gw = ecs.describe_gateway(gateway=arn)["gateway"]
        if gw["status"] != "UPDATE_IN_PROGRESS":
            return gw
        if time.monotonic() > stop:
            raise AssertionError(f"the gateway was still {gw['status']!r} when the wait ran out")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _active(ctx, ecs, arn: str) -> dict:
    """DescribeGateway once the new gateway reads ACTIVE, the status creation ends in."""
    stop = time.monotonic() + _wait_cap(ctx, 300.0)
    pause = 1.0
    while True:
        gw = ecs.describe_gateway(gateway=arn)["gateway"]
        if gw["status"] == "ACTIVE":
            return gw
        if time.monotonic() > stop:
            raise AssertionError(f"the new gateway read {gw['status']!r}, expected 'ACTIVE', when the wait ran out")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _make_gateway(ecs, attempts: int = 8, **request) -> dict:
    """CreateGateway, retried a bounded number of times while the new role propagates."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return ecs.create_gateway(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "AccessDeniedException" or "role" in (err.get("Message") or "").lower()
            if not propagating or attempt == attempts - 1:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("CreateGateway was never accepted")


def _remove_gateway(ctx, ecs, arn: str, name: str, alive: dict) -> None:
    """DeleteGateway, then read ListGateways until the name no longer lists."""
    _settled(ctx, ecs, arn)
    _unless_gone(lambda: ecs.delete_gateway(gateway=arn), "GatewayNotFoundException")()
    stop = time.monotonic() + _wait_cap(ctx, 180.0)
    while ecs.list_gateways(names=[name])["gateways"]:
        if time.monotonic() > stop:
            raise AssertionError("the gateway still lists after DeleteGateway")
        time.sleep(2)
    alive["gateway"] = False


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateGateway replaces the updatable hostSharedAlb settings with the request: sending only
    maxAlbCount resets httpDesync to defensive and drops the test-traffic rule, while scheme,
    subnets, port and protocol, which no update can change, stay as created."""
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    alive = {"gateway": False}

    role = ctx.unique_name("sim2real-gwreset-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _remove_role() -> None:
        if alive["gateway"]:
            raise AssertionError("the role was kept because its gateway was not confirmed deleted")
        _unless_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="network-read"), "NoSuchEntity")()
        _unless_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()

    ctx.on_cleanup(_remove_role)
    iam.put_role_policy(
        RoleName=role,
        PolicyName="network-read",
        PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": _ROLE_ACTIONS, "Resource": "*"}]}
        ),
    )

    name = ctx.unique_name("sim2real-gwreset-")
    subnets = list(ctx.network().subnet_ids[:2])
    arn = _make_gateway(
        ecs,
        name=name,
        infrastructureRoleArn=role_arn,
        deletionProtection=False,
        tags=[{"key": "sim2real", "value": CHECK}],
        configuration={
            "hostSharedAlb": {
                "scheme": "internal",
                "maxAlbCount": 3,
                "httpDesync": "strictest",
                "testTrafficRules": {"header": _HEADER},
                "networkConfiguration": {"subnets": subnets, "ipAddressType": "ipv4"},
            }
        },
    )["gatewayArn"]
    alive["gateway"] = True
    ctx.on_cleanup(lambda: _remove_gateway(ctx, ecs, arn, name, alive))

    before = _active(ctx, ecs, arn)["configuration"]["hostSharedAlb"]
    seen = (before.get("maxAlbCount"), before.get("httpDesync"), before.get("testTrafficRules"))
    assert seen == (3, "strictest", {"header": _HEADER}), f"the new gateway reads {before!r}"
    net = before.get("networkConfiguration") or {}
    created = (before.get("scheme"), sorted(net.get("subnets") or []), net.get("ipAddressType"))
    assert created == ("internal", sorted(subnets), "ipv4"), (
        f"the new gateway reads scheme, subnets, ipAddressType {created!r}, "
        f"expected 'internal', the {len(subnets)} requested subnets and 'ipv4'"
    )
    listener = (before.get("port"), before.get("protocol"))
    assert listener == (443, "HTTPS"), f"the new gateway's listener reads {listener!r}, expected (443, 'HTTPS')"

    reply = ecs.update_gateway(
        gateway=arn,
        infrastructureRoleArn=role_arn,
        deletionProtection=False,
        configuration={"hostSharedAlb": {"maxAlbCount": 2}},
    )
    assert (reply["gatewayArn"], reply["name"]) == (arn, name), "UpdateGateway answered for another gateway"

    after_gw = _settled(ctx, ecs, arn)
    after = after_gw["configuration"]["hostSharedAlb"]
    assert after_gw["status"] == "UPDATE_COMPLETE", f"the update settled as {after_gw['status']!r}"
    seen = (after.get("maxAlbCount"), after.get("httpDesync"), "testTrafficRules" in after)
    assert seen == (2, "defensive", False), (
        f"after updating only maxAlbCount the gateway reads maxAlbCount, httpDesync, has-test-rules {seen!r}, "
        "expected 2, the default 'defensive' and no test-traffic rule"
    )
    kept = (after.get("scheme"), after.get("port"), after.get("protocol"), after.get("networkConfiguration"))
    assert kept == ("internal", 443, "HTTPS", net), (
        f"settings UpdateGateway cannot change moved: scheme, port, protocol, network read {kept!r} after the "
        f"update, expected 'internal', 443, 'HTTPS' and the created network {net!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
