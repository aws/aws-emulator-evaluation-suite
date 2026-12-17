"""create-gateway-repeated-client-token-returns-one-gateway."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-repeated-client-token-returns-one-gateway"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _drop(undo, *gone_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _gateway_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gwidem-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _remove_gateway(ctx, bac, gateway_id: str) -> None:
    """Delete the gateway once it has settled, then wait until reads refuse it."""
    deadline = time.monotonic() + min(240.0, max(20.0, (ctx.time_left() or 240.0) - 10.0))
    while True:
        try:
            status = bac.get_gateway(gatewayIdentifier=gateway_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "UPDATING", "DELETING"):
            try:
                bac.delete_gateway(gatewayIdentifier=gateway_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"gateway still present in status {status!r}")
        time.sleep(2)


def _named(bac, name: str) -> list[dict]:
    return [
        g
        for page in bac.get_paginator("list_gateways").paginate()
        for g in page["items"]
        if g["name"] == name
    ]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateGateway repeated with one client token and identical parameters returns the first
    gateway and creates no second one, while the same name under a new token is refused.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CreateGateway.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    role_arn = _gateway_role(ctx)
    name = ctx.unique_name("sim2real-gwidem-")
    token = uuid.uuid4().hex + uuid.uuid4().hex[:8]
    request = {
        "name": name,
        "roleArn": role_arn,
        "authorizerType": "AWS_IAM",
        "description": "client token replay",
        "clientToken": token,
        "tags": {"sim2real": CHECK},
    }

    first = None
    for attempt in range(8):
        try:
            first = bac.create_gateway(**request)
            break
        except ClientError as exc:
            # A freshly created role is refused as not assumable until IAM propagates it.
            err = exc.response["Error"]
            propagating = err["Code"] in ("ValidationException", "AccessDeniedException") and (
                "not authorized to perform AssumeRole" in err.get("Message", "")
            )
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    first_id = first["gatewayId"]
    ctx.on_cleanup(lambda: _remove_gateway(ctx, bac, first_id))

    second = bac.create_gateway(**request)
    second_id = second["gatewayId"]
    if second_id != first_id:
        ctx.on_cleanup(lambda: _remove_gateway(ctx, bac, second_id))
    assert second_id == first_id, "the repeated create returned a different gatewayId than the first"
    assert second["gatewayArn"] == first["gatewayArn"], "the repeated create returned a different gatewayArn"
    assert second["createdAt"] == first["createdAt"], (
        f"the repeated create reported createdAt {second['createdAt']!r}, the first {first['createdAt']!r}"
    )

    deadline = time.monotonic() + 180
    while True:
        gw = bac.get_gateway(gatewayIdentifier=first_id)
        if gw["status"] != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert gw["status"] == "READY", f"gateway settled in {gw['status']!r}, expected 'READY'"

    third = bac.create_gateway(**request)
    assert third["gatewayId"] == first_id, "a create repeated after the gateway was READY returned another gateway"

    deadline = time.monotonic() + 60
    while True:
        listed = _named(bac, name)
        if listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert [g["gatewayId"] == first_id for g in listed] == [True], (
        f"ListGateways shows {len(listed)} gateway(s) named after the request, expected the one first created"
    )

    def _same_name_new_token():
        made = bac.create_gateway(**{**request, "clientToken": uuid.uuid4().hex + "0" * 8})
        if made["gatewayId"] != first_id:
            ctx.on_cleanup(lambda: _remove_gateway(ctx, bac, made["gatewayId"]))
        return made

    code, message = _refusal(_same_name_new_token)
    assert code == "ConflictException" and (
        message.startswith("A gateway with name '") and message.endswith("' already exists in this account")
    ), f"a create of the same name under a new token answered {code!r} {message!r}"
    assert len(_named(bac, name)) == 1, "the refused create left a second gateway with the name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
