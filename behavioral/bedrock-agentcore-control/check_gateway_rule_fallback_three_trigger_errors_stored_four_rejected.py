"""gateway-rule-fallback-three-trigger-errors-stored-four-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-rule-fallback-three-trigger-errors-stored-four-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_SETTLING = {"CREATING", "UPDATING", "SYNCHRONIZING"}
_TRIGGERS = ["CONNECTION_ERROR", "FIRST_BYTE_TIMEOUT", "UNROUTABLE"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(read, budget_s: float = 300.0) -> dict:
    """Poll ``read()`` until its status leaves the transitional set; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if seen["status"] not in _SETTLING:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"status still {seen['status']!r} after {budget_s}s")
        time.sleep(2)


def _delete_and_wait(delete, read, budget_s: float = 300.0) -> None:
    """Delete, then poll ``read()`` until it answers ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"resource still readable {budget_s}s after its delete")
        time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; an accepted call raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


def _route_with_fallback(target: str, errors: list) -> list:
    return [{"routeToTarget": {"staticRoute": {
        "targetName": target,
        "model": "primary-model",
        "fallback": {
            "triggerOn": {"errors": errors},
            "targetFallback": [{"targetName": target, "model": "standby-model"}],
        },
    }}}]


def _priorities(control, gateway_id: str) -> list:
    seen, token = [], None
    while True:
        page = control.list_gateway_rules(
            gatewayIdentifier=gateway_id, **({"nextToken": token} if token else {})
        )
        seen.extend(r["priority"] for r in page["gatewayRules"])
        token = page.get("nextToken")
        if not token:
            return sorted(seen)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A model fallback on an inference target accepts all three trigger errors and stores them,
    while a fourth entry is refused by the 1-to-3 bound and leaves no rule behind.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-rules.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-inference-provider.html
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")
    apigw = ctx.client("apigatewayv2")

    role_name = ctx.unique_name("sim2real-fbtrig-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    # The check's own HTTP API gives the inference target an HTTPS endpoint; nothing is sent to it.
    api = apigw.create_api(
        Name=ctx.unique_name("sim2real-fbtrig-"), ProtocolType="HTTP", Tags={"sim2real": CHECK}
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api(ApiId=api_id), "NotFoundException"))

    gateway = control.create_gateway(
        name=ctx.unique_name("sim2real-fbtrig-"), roleArn=role_arn, authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _delete_and_wait(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
    ))
    assert re.fullmatch(r"([0-9a-z][-]?){1,100}-[0-9a-z]{10}", gateway_id), (
        f"gateway id {gateway_id!r} does not have the documented form"
    )
    gw = _settle(lambda: control.get_gateway(gatewayIdentifier=gateway_id))
    assert gw["status"] == "READY", f"gateway settled as {gw['status']!r}, expected READY"

    target = "modelpool"
    target_id = control.create_gateway_target(
        gatewayIdentifier=gateway_id,
        name=target,
        targetConfiguration={"inference": {"provider": {
            "endpoint": api["ApiEndpoint"],
            "operations": [{
                "path": "/v1/chat/completions",
                "models": [{"model": "primary-model"}, {"model": "standby-model"}],
            }],
        }}},
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    )["targetId"]
    ctx.on_cleanup(lambda: _delete_and_wait(
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
    ))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", target_id), (
        f"target id {target_id!r} is not ten alphanumerics"
    )
    tgt = _settle(lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id))
    assert tgt["status"] == "READY", f"inference target settled as {tgt['status']!r}, expected READY"
    _settle(lambda: control.get_gateway(gatewayIdentifier=gateway_id))

    created = control.create_gateway_rule(
        gatewayIdentifier=gateway_id, priority=100, actions=_route_with_fallback(target, _TRIGGERS),
    )
    rule_id = created["ruleId"]
    ctx.on_cleanup(_teardown(
        lambda: control.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", rule_id), (
        f"rule id {rule_id!r} is not a UUID"
    )
    stored = _settle(lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id))
    assert stored["status"] == "ACTIVE", f"three-trigger rule settled as {stored['status']!r}"
    route = stored["actions"][0]["routeToTarget"]["staticRoute"]
    kept = route["fallback"]["triggerOn"]["errors"]
    assert sorted(kept) == sorted(_TRIGGERS), f"stored trigger errors are {kept!r}, sent {_TRIGGERS!r}"
    standby = [(f["targetName"], f.get("model")) for f in route["fallback"]["targetFallback"]]
    assert standby == [(target, "standby-model")], f"stored fallback chain is {standby!r}"

    four = _TRIGGERS + ["UNROUTABLE"]
    over = _refusal(lambda: control.create_gateway_rule(
        gatewayIdentifier=gateway_id, priority=200, actions=_route_with_fallback(target, four),
    ))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '[{', '.join(four)}]' at "
        "'actions.1.member.routeToTarget.staticRoute.fallback.triggerOn.errors' failed to satisfy "
        "constraint: Member must have length less than or equal to 3",
    )
    assert over == expected, f"four trigger errors answered {over!r}, expected {expected!r}"

    listed = _priorities(control, gateway_id)
    assert listed == [100], f"gateway lists rule priorities {listed!r}, expected only [100]"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
