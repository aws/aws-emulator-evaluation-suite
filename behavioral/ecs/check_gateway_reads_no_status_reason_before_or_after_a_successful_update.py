"""gateway-reads-no-status-reason-before-or-after-a-successful-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-reads-no-status-reason-before-or-after-a-successful-update"
GROUP = "gateway"
SERVICES = ["ecs", "iam"]

# Describe-only network permissions: a gateway with no service behind it builds no load balancer.
_NETWORK_READS = [
    "ec2:DescribeVpcs",
    "ec2:DescribeSubnets",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeRouteTables",
    "elasticloadbalancing:DescribeLoadBalancers",
    "elasticloadbalancing:DescribeListeners",
]
_SETTLING = ("CREATE_IN_PROGRESS", "UPDATE_IN_PROGRESS")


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


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(15.0, min(cap, left - 15.0)))


def _settled(ctx, ecs, arn: str, waiting: tuple[str, ...] = _SETTLING) -> dict:
    """DescribeGateway once the gateway's status has left every status in ``waiting``."""
    stop = _deadline(ctx, 300.0)
    while True:
        gateway = ecs.describe_gateway(gateway=arn)["gateway"]
        if gateway["status"] not in waiting:
            return gateway
        if time.monotonic() > stop:
            raise AssertionError(f"the gateway stayed {gateway['status']!r} past the wait")
        time.sleep(2)


def _create_gateway(ecs, request: dict) -> dict:
    """CreateGateway, retried a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return ecs.create_gateway(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "AccessDeniedException" or "role" in err.get("Message", "").lower()
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2.0 * 1.6 ** attempt, 15.0))
    raise AssertionError("CreateGateway was never attempted")


def _drop_gateway(ctx, ecs, arn: str, name: str, state: dict) -> None:
    """DeleteGateway, then poll ListGateways until the gateway's name no longer lists."""
    _teardown(lambda: ecs.delete_gateway(gateway=arn), "GatewayNotFoundException")()
    stop = _deadline(ctx, 180.0)
    while True:
        if not ecs.list_gateways(names=[name])["gateways"]:
            state["live"] = False
            return
        if time.monotonic() > stop:
            raise AssertionError("the gateway still lists after DeleteGateway")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A newly created gateway settles ACTIVE with no statusReason and no failures; it stays so
    after a successful UpdateGateway, and once deleted it no longer lists.
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    state = {"live": False}

    role = ctx.unique_name("sim2real-gwreason-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role() -> None:
        if state["live"]:
            raise AssertionError("role kept: the gateway using it was not confirmed deleted")
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="network-reads"),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()

    ctx.on_cleanup(_drop_role)
    iam.put_role_policy(
        RoleName=role, PolicyName="network-reads",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": _NETWORK_READS, "Resource": "*"}]}),
    )

    name = ctx.unique_name("sim2real-gwreason-")
    made = _create_gateway(ecs, {
        "name": name,
        "infrastructureRoleArn": role_arn,
        "deletionProtection": False,
        "configuration": {"hostSharedAlb": {
            "scheme": "internal",
            "maxAlbCount": 3,
            "networkConfiguration": {"subnets": list(ctx.network().subnet_ids[:2]),
                                     "ipAddressType": "ipv4"},
        }},
        "tags": [{"key": "sim2real", "value": CHECK}],
    })
    arn = made["gatewayArn"]
    state["live"] = True
    ctx.on_cleanup(lambda: _drop_gateway(ctx, ecs, arn, name, state))
    assert made["name"] == name, f"CreateGateway answered for {made['name']!r}, not the new gateway"

    fresh = _settled(ctx, ecs, arn)
    seen = (fresh["status"], "statusReason" in fresh, fresh.get("failures", []))
    assert seen == ("ACTIVE", False, []), (
        f"a never-updated gateway read status, has-statusReason, failures {seen!r}; "
        f"statusReason was {fresh.get('statusReason')!r}"
    )

    ecs.update_gateway(
        gateway=arn, infrastructureRoleArn=role_arn, deletionProtection=False,
        configuration={"hostSharedAlb": {"maxAlbCount": 2}},
    )
    # A read just after UpdateGateway may still show the pre-update ACTIVE state.
    updated = _settled(ctx, ecs, arn, _SETTLING + ("ACTIVE",))
    seen = (updated["status"], updated["configuration"]["hostSharedAlb"].get("maxAlbCount"),
            "statusReason" in updated, updated.get("failures", []))
    assert seen == ("UPDATE_COMPLETE", 2, False, []), (
        f"after a successful update the gateway read status, maxAlbCount, has-statusReason, "
        f"failures {seen!r}; statusReason was {updated.get('statusReason')!r}"
    )

    listed = [g["gatewayArn"] for g in ecs.list_gateways(names=[name])["gateways"]]
    assert listed == [arn], f"ListGateways by the live gateway's name returned {len(listed)} ARNs, " \
        f"matching it: {arn in listed}"

    _drop_gateway(ctx, ecs, arn, name, state)
    assert ecs.list_gateways(names=[name])["gateways"] == [], "the deleted gateway still lists"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
