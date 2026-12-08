"""update-gateway-rejects-zero-alb-ceiling."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-gateway-rejects-zero-alb-ceiling"
GROUP = "gateway"
SERVICES = ["ecs", "iam"]

_FLOOR = 1

# Read-only actions: with no service behind it the gateway provisions no load balancer.
_READ_ACTIONS = [
    "ec2:DescribeSubnets",
    "ec2:DescribeVpcs",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeRouteTables",
    "elasticloadbalancing:DescribeLoadBalancers",
    "elasticloadbalancing:DescribeListeners",
]


def _drop(undo, *absent_codes: str):
    """Cleanup wrapper: ``undo()`` must succeed unless AWS answers one of ``absent_codes``."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _rejected(fn):
    """The (code, message) pair ``fn`` is refused with; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(20.0, min(cap, left - 20.0))


def _described(ctx, ecs, arn: str) -> dict:
    """The gateway as DescribeGateway reads it once no update is in progress."""
    stop = time.monotonic() + _wait_s(ctx, 300.0)
    gap = 1.5
    while True:
        gateway = ecs.describe_gateway(gateway=arn)["gateway"]
        if gateway["status"] != "UPDATE_IN_PROGRESS":
            return gateway
        if time.monotonic() > stop:
            raise AssertionError(f"the gateway stayed {gateway['status']!r} past the wait")
        time.sleep(gap)
        gap = min(gap * 2, 12.0)


def _delete_and_confirm(ctx, ecs, arn: str, name: str, role_arn: str, held: dict) -> None:
    """Lift any deletion protection, DeleteGateway, then read ListGateways until the name is absent."""
    if ecs.list_gateways(names=[name])["gateways"]:
        if _described(ctx, ecs, arn).get("deletionProtection"):
            ecs.update_gateway(
                gateway=arn, infrastructureRoleArn=role_arn, deletionProtection=False,
                configuration={"hostSharedAlb": {}},
            )
            _described(ctx, ecs, arn)
        _drop(lambda: ecs.delete_gateway(gateway=arn), "GatewayNotFoundException")()
    stop = time.monotonic() + _wait_s(ctx, 180.0)
    while ecs.list_gateways(names=[name])["gateways"]:
        if time.monotonic() > stop:
            raise AssertionError("the gateway still lists after DeleteGateway")
        time.sleep(2)
    held["gateway"] = False


def _create(ecs, tries: int = 8, **request) -> dict:
    """CreateGateway, retried at most ``tries`` times while IAM propagates the new role."""
    gap = 2.0
    for n in range(tries):
        try:
            return ecs.create_gateway(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            iam_lag = err["Code"] == "AccessDeniedException" or "role" in (err.get("Message") or "").lower()
            if not iam_lag or n == tries - 1:
                raise
            time.sleep(gap)
            gap = min(gap * 1.7, 20.0)
    raise AssertionError("CreateGateway retries exhausted")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateGateway refuses a maxAlbCount of 0 and leaves the gateway's settings untouched,
    while the same update with a ceiling of 1 is applied and reads back."""
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    who = ctx.client("sts").get_caller_identity()
    partition, account = who["Arn"].split(":")[1], who["Account"]

    held = {"gateway": False}

    role = ctx.unique_name("sim2real-gwcap-role-")
    assume = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume))["Role"]["Arn"]

    def _drop_role() -> None:
        if held["gateway"]:
            raise AssertionError("infrastructure role kept: its gateway was not confirmed deleted")
        _drop(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-network"), "NoSuchEntity")()
        _drop(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()

    ctx.on_cleanup(_drop_role)
    assert re.fullmatch(rf"arn:{partition}:iam::\d{{12}}:role/{re.escape(role)}", role_arn), (
        "CreateRole returned a role ARN of an unexpected shape"
    )
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-network",
        PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": _READ_ACTIONS, "Resource": "*"}]}
        ),
    )

    subnets = list(ctx.network().subnet_ids[:2])
    name = ctx.unique_name("sim2real-gwcap-")
    created = _create(
        ecs,
        name=name,
        infrastructureRoleArn=role_arn,
        deletionProtection=False,
        configuration={
            "hostSharedAlb": {
                "scheme": "internal",
                "maxAlbCount": 4,
                "httpDesync": "monitor",
                "networkConfiguration": {"subnets": subnets, "ipAddressType": "ipv4"},
            }
        },
    )
    arn = created["gatewayArn"]
    held["gateway"] = True
    ctx.on_cleanup(lambda: _delete_and_confirm(ctx, ecs, arn, name, role_arn, held))
    assert re.fullmatch(
        rf"arn:{partition}:ecs:{ctx.region}:{account}:gateway/{re.escape(name)}/[0-9a-f-]{{32,36}}", arn
    ), "CreateGateway returned a gateway ARN of an unexpected shape"
    start = _described(ctx, ecs, arn)
    assert start["configuration"]["hostSharedAlb"]["maxAlbCount"] == 4, (
        f"the new gateway reads maxAlbCount {start['configuration']['hostSharedAlb'].get('maxAlbCount')!r}, expected 4"
    )

    def _update(ceiling: int) -> dict:
        return ecs.update_gateway(
            gateway=arn,
            infrastructureRoleArn=role_arn,
            deletionProtection=False,
            configuration={"hostSharedAlb": {"maxAlbCount": ceiling, "httpDesync": "strictest"}},
        )

    below = _FLOOR - 1
    code, message = _rejected(lambda: _update(below))
    assert (code, message) == (
        "InvalidParameterException",
        f"maxAlbCount must be at least {_FLOOR}, got {below}",
    ), f"a maxAlbCount of {below} was refused with {code}: {message!r}"

    after_refusal = _described(ctx, ecs, arn)
    alb = after_refusal["configuration"]["hostSharedAlb"]
    seen = (after_refusal["status"], after_refusal["deletionProtection"], alb.get("maxAlbCount"), alb.get("httpDesync"))
    assert seen == (start["status"], False, 4, "monitor"), (
        f"a refused update changed the gateway: status, protection, maxAlbCount, httpDesync read {seen!r}"
    )

    accepted = _update(_FLOOR)
    assert (accepted["gatewayArn"], accepted["name"]) == (arn, name), "UpdateGateway answered for another gateway"
    applied = _described(ctx, ecs, arn)
    alb = applied["configuration"]["hostSharedAlb"]
    assert (applied["status"], alb.get("maxAlbCount"), alb.get("httpDesync")) == ("UPDATE_COMPLETE", _FLOOR, "strictest"), (
        f"the ceiling-1 update settled as {applied['status']!r}, maxAlbCount {alb.get('maxAlbCount')!r}, "
        f"httpDesync {alb.get('httpDesync')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
