"""create-gateway-without-host-shared-alb-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-without-host-shared-alb-rejected"
GROUP = "gateway"
SERVICES = ["ecs", "iam"]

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


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, but AWS answered {answer!r}")


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 30.0))


def _listed(ecs, name: str) -> list:
    return [g["gatewayArn"] for g in ecs.list_gateways(names=[name])["gateways"]]


def _retire_gateway(ctx, ecs, arn: str, name: str, state: dict) -> None:
    """DeleteGateway, then read ListGateways until the name no longer lists."""
    _teardown(lambda: ecs.delete_gateway(gateway=arn), "GatewayNotFoundException")()
    deadline = time.monotonic() + _budget(ctx, 180.0)
    while _listed(ecs, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"gateway {name!r} still lists after DeleteGateway")
        time.sleep(2)
    state["gateway_live"] = False


def _accepted_once_role_propagates(ecs, request: dict) -> dict:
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGateway refuses a configuration that names no hostSharedAlb variant and creates nothing;
    the same request carrying hostSharedAlb is accepted and lists under its name."""
    ecs = ctx.client("ecs")
    raw = ctx.client("ecs", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    state = {"gateway_live": False}

    role = ctx.unique_name("sim2real-gwreq-role-")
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

    alb = {
        "scheme": "internal",
        "networkConfiguration": {"subnets": list(ctx.network().subnet_ids[:2]), "ipAddressType": "ipv4"},
    }

    def _request(name: str) -> dict:
        return {
            "name": name,
            "infrastructureRoleArn": role_arn,
            "deletionProtection": False,
            "tags": [{"key": "sim2real", "value": CHECK}],
        }

    # A first gateway proves the role is usable, so no refusal below can be an IAM propagation answer.
    warm = ctx.unique_name("sim2real-gwreq-warm-")
    first = _accepted_once_role_propagates(ecs, {**_request(warm), "configuration": {"hostSharedAlb": alb}})
    first_arn = first["gatewayArn"]
    state["gateway_live"] = True
    ctx.on_cleanup(lambda: _retire_gateway(ctx, ecs, first_arn, warm, state))
    _retire_gateway(ctx, ecs, first_arn, warm, state)

    name = ctx.unique_name("sim2real-gwreq-")
    no_variant = _refusal(lambda: raw.create_gateway(**_request(name), configuration={}))
    assert no_variant == ("InvalidParameterException", "configuration.hostSharedAlb is required; HOST_SHARED_ALB is the only supported configuration type"), (
        f"CreateGateway with an empty configuration was refused with {no_variant!r}"
    )
    left_behind = _listed(ecs, name)
    assert left_behind == [], f"a refused CreateGateway left {len(left_behind)} gateway(s) under its name"

    accepted = ecs.create_gateway(**_request(name), configuration={"hostSharedAlb": alb})
    arn = accepted["gatewayArn"]
    state["gateway_live"] = True
    ctx.on_cleanup(lambda: _retire_gateway(ctx, ecs, arn, name, state))
    gw = ecs.describe_gateway(gateway=arn)["gateway"]
    assert (gw["name"], gw["configuration"]["hostSharedAlb"].get("scheme")) == (name, "internal"), (
        f"the accepted gateway reads name and scheme {(gw['name'], gw['configuration']['hostSharedAlb'].get('scheme'))!r}"
    )
    assert _listed(ecs, name) == [arn], "ListGateways by name does not return exactly the accepted gateway"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
