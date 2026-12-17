"""update-gateway-without-test-traffic-rules-clears-them."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-gateway-without-test-traffic-rules-clears-them"
GROUP = "gateway"
SERVICES = ["ecs", "iam"]

_HEADER = "x-canary-route"

# A gateway with no service attached manages no load balancer; its role only has to read the network.
_NETWORK_READS = [
    "ec2:DescribeVpcs",
    "ec2:DescribeSubnets",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeRouteTables",
    "elasticloadbalancing:DescribeLoadBalancers",
    "elasticloadbalancing:DescribeListeners",
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless AWS answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 30.0))


def _await(ctx, ecs, arn: str, wanted: set, reached=lambda gw: True) -> dict:
    """DescribeGateway until the status is one of ``wanted`` and ``reached(gw)`` holds; any other
    terminal status fails at once."""
    deadline = time.monotonic() + _budget(ctx, 300.0)
    pause = 1.0
    while True:
        gw = ecs.describe_gateway(gateway=arn)["gateway"]
        if gw["status"] in wanted and reached(gw):
            return gw
        if gw["status"] in {"UPDATE_FAILED", "DELETED"} - wanted:
            raise AssertionError(f"gateway reached {gw['status']!r} while waiting for {sorted(wanted)}")
        if time.monotonic() > deadline:
            raise AssertionError(f"gateway still {gw['status']!r} when the wait for {sorted(wanted)} ran out")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _retire_gateway(ctx, ecs, arn: str, name: str, role_arn: str, state: dict) -> None:
    """Lift deletion protection if set, DeleteGateway, then read ListGateways until the name is gone."""
    idle = {"ACTIVE", "UPDATE_COMPLETE", "UPDATE_FAILED"}
    if ecs.list_gateways(names=[name])["gateways"] and _await(ctx, ecs, arn, idle).get("deletionProtection"):
        ecs.update_gateway(
            gateway=arn, infrastructureRoleArn=role_arn, deletionProtection=False,
            configuration={"hostSharedAlb": {}},
        )
        _await(ctx, ecs, arn, idle, lambda gw: gw.get("deletionProtection") is False)
    _teardown(lambda: ecs.delete_gateway(gateway=arn), "GatewayNotFoundException")()
    deadline = time.monotonic() + _budget(ctx, 180.0)
    while ecs.list_gateways(names=[name])["gateways"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"gateway {name!r} still lists after DeleteGateway")
        time.sleep(2)
    state["gateway_live"] = False


def _create_gateway(ecs, request: dict) -> dict:
    """CreateGateway, retried a bounded number of times while the new role propagates."""
    pause = 2.0
    for attempt in range(8):
        try:
            return ecs.create_gateway(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "AccessDeniedException" or "role" in (err.get("Message") or "").lower()
            if not propagating or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 1.6, 15.0)
    raise AssertionError("CreateGateway never accepted the infrastructure role")


def _rules(gw: dict):
    return gw["configuration"]["hostSharedAlb"].get("testTrafficRules")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An UpdateGateway that omits testTrafficRules and deletionProtection removes the test traffic
    rule and turns deletion protection back on, while applying the fields it carries."""
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    state = {"gateway_live": False}

    role = ctx.unique_name("sim2real-gwttr-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role() -> None:
        if state["gateway_live"]:
            raise AssertionError("role kept because its gateway was not confirmed deleted")
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="network-reads"), "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()

    ctx.on_cleanup(_drop_role)
    iam.put_role_policy(
        RoleName=role,
        PolicyName="network-reads",
        PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": _NETWORK_READS, "Resource": "*"}]}
        ),
    )

    name = ctx.unique_name("sim2real-gwttr-")
    sent_rule = {"header": {"name": _HEADER, "values": ["blue", "green"]}}
    created = _create_gateway(
        ecs,
        {
            "name": name,
            "infrastructureRoleArn": role_arn,
            "deletionProtection": False,
            "configuration": {
                "hostSharedAlb": {
                    "scheme": "internal",
                    "maxAlbCount": 3,
                    "httpDesync": "defensive",
                    "networkConfiguration": {"subnets": list(ctx.network().subnet_ids[:2]), "ipAddressType": "ipv4"},
                    "testTrafficRules": sent_rule,
                }
            },
            "tags": [{"key": "sim2real", "value": CHECK}],
        },
    )
    arn = created["gatewayArn"]
    state["gateway_live"] = True
    ctx.on_cleanup(lambda: _retire_gateway(ctx, ecs, arn, name, role_arn, state))

    before = _await(ctx, ecs, arn, {"ACTIVE"})
    assert _rules(before) == sent_rule, f"the new gateway reads testTrafficRules {_rules(before)!r}, sent {sent_rule!r}"

    ecs.update_gateway(gateway=arn, infrastructureRoleArn=role_arn, configuration={"hostSharedAlb": {"httpDesync": "strictest"}})
    cleared = _await(
        ctx, ecs, arn, {"UPDATE_COMPLETE"},
        lambda gw: gw["configuration"]["hostSharedAlb"].get("httpDesync") == "strictest",
    )
    alb = cleared["configuration"]["hostSharedAlb"]
    assert "testTrafficRules" not in alb, (
        f"an update omitting testTrafficRules left them on the gateway: {alb.get('testTrafficRules')!r}"
    )
    assert cleared.get("deletionProtection") is True, (
        f"an update omitting deletionProtection reads it as {cleared.get('deletionProtection')!r}"
    )
    listed = [g for g in ecs.list_gateways(names=[name])["gateways"] if g.get("gatewayArn") == arn]
    assert len(listed) == 1, f"ListGateways by name returned {len(listed)} entries for the gateway"

    restored_rule = {"header": {"name": _HEADER, "values": ["canary"]}}
    ecs.update_gateway(
        gateway=arn,
        infrastructureRoleArn=role_arn,
        deletionProtection=False,
        configuration={"hostSharedAlb": {"testTrafficRules": restored_rule}},
    )
    restored = _await(ctx, ecs, arn, {"UPDATE_COMPLETE"}, lambda gw: _rules(gw) == restored_rule)
    assert restored.get("deletionProtection") is False, (
        f"an update sending deletionProtection false reads it as {restored.get('deletionProtection')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
