"""create-gateway-accepts-role-agentcore-cannot-assume-then-swaps-role."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-accepts-role-agentcore-cannot-assume-then-swaps-role"
GROUP = "iam-trust"
SERVICES = ["bedrock-agentcore-control", "iam"]

_FOREIGN_PRINCIPAL = "lambda.amazonaws.com"
_AGENTCORE_PRINCIPAL = "bedrock-agentcore.amazonaws.com"
_SETTLING = ("CREATING", "UPDATING")


def _trust(principal: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(control, gateway_id: str, budget_s: float = 180.0) -> dict:
    """GetGateway once the gateway has left CREATING and UPDATING."""
    deadline = time.monotonic() + budget_s
    while True:
        read = control.get_gateway(gatewayIdentifier=gateway_id)
        if read["status"] not in _SETTLING:
            return read
        if time.monotonic() > deadline:
            raise AssertionError(f"gateway still {read['status']!r} after {budget_s} s")
        time.sleep(2)


def _drop_gateway(control, gateway_id: str) -> None:
    """Delete the gateway once it settles and wait until reads report it gone."""
    try:
        _settled(control, gateway_id)
        control.delete_gateway(gatewayIdentifier=gateway_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            control.get_gateway(gatewayIdentifier=gateway_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("gateway still readable 120 s after DeleteGateway")
        time.sleep(2)


def _make_role(ctx, iam, prefix: str, principal: str) -> str:
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_trust(principal),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateGateway takes its roleArn without assuming it: a role only Lambda may assume still
    yields a READY gateway, and UpdateGateway swaps in an AgentCore-trusted role that reads back.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-prerequisites-permissions.html
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    foreign_arn = _make_role(ctx, iam, "sim2real-xsvc-gwlambda-", _FOREIGN_PRINCIPAL)
    trusted_arn = _make_role(ctx, iam, "sim2real-xsvc-gwagent-", _AGENTCORE_PRINCIPAL)

    gateway_name = ctx.unique_name("sim2real-xsvc-gw-")
    made = control.create_gateway(
        name=gateway_name,
        roleArn=foreign_arn,
        authorizerType="AWS_IAM",
        protocolType="MCP",
        tags={"sim2real": CHECK},
    )
    gateway_id = made["gatewayId"]
    ctx.on_cleanup(lambda gid=gateway_id: _drop_gateway(control, gid))

    first = _settled(control, gateway_id)
    assert first["status"] == "READY", (
        f"expected a gateway whose role AgentCore cannot assume to reach READY, got "
        f"{first['status']!r} with reasons {first.get('statusReasons')!r}"
    )
    assert first["roleArn"] == foreign_arn, "GetGateway reports another roleArn than CreateGateway sent"

    control.update_gateway(
        gatewayIdentifier=gateway_id,
        name=gateway_name,
        roleArn=trusted_arn,
        authorizerType="AWS_IAM",
        protocolType="MCP",
    )
    second = _settled(control, gateway_id)
    assert second["status"] == "READY", f"expected READY after UpdateGateway, got {second['status']!r}"
    assert second["roleArn"] == trusted_arn, (
        "GetGateway after UpdateGateway does not report the AgentCore-trusted role"
    )
    assert second["roleArn"] != foreign_arn, "the first role is still the gateway's role"

    listed, token = {}, None
    while True:
        page = control.list_gateways(**({"nextToken": token} if token else {}))
        listed.update({item["gatewayId"]: item for item in page["items"]})
        token = page.get("nextToken")
        if not token:
            break
    assert gateway_id in listed, "the gateway is missing from ListGateways"
    assert listed[gateway_id]["name"] == gateway_name, (
        f"ListGateways names the gateway {listed[gateway_id]['name']!r}, expected {gateway_name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
