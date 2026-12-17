"""gateway-rule-weighted-route-weight-99-stored-100-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-rule-weighted-route-weight-99-stored-100-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_PENDING = ("CREATING", "UPDATING", "SYNCHRONIZING")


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


def _until_settled(read, budget_s: float = 300.0) -> dict:
    """Read until the status is no longer pending; raise when the budget runs out."""
    stop = time.monotonic() + budget_s
    while True:
        current = read()
        if current["status"] not in _PENDING:
            return current
        if time.monotonic() > stop:
            raise AssertionError(f"still {current['status']!r} after {budget_s}s")
        time.sleep(2)


def _gone(delete, read, budget_s: float = 300.0) -> None:
    """Send ``delete()`` and read until the resource answers ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"still readable {budget_s}s after the delete was accepted")
        time.sleep(2)


def _rejection(call) -> tuple[str, str]:
    """Return the (code, message) ``call`` is refused with; raise if it is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _split(blue: int, green: int) -> list:
    return [{"routeToTarget": {"weightedRoute": {"trafficSplit": [
        {"name": "blue-leg", "weight": blue, "targetName": "blueservice"},
        {"name": "green-leg", "weight": green, "targetName": "greenservice"},
    ]}}}]


def _listed_rule_ids(control, gateway_id: str) -> set:
    found, token = set(), None
    while True:
        kwargs = {"gatewayIdentifier": gateway_id}
        if token:
            kwargs["nextToken"] = token
        page = control.list_gateway_rules(**kwargs)
        found.update(r["ruleId"] for r in page["gatewayRules"])
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A weighted route between two targets stores a 99/1 split at the weight range's upper end;
    a leg weighted 100 is refused by the 1-to-99 bound and no second rule is created.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-rules.html
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")
    apigw = ctx.client("apigatewayv2")

    role_name = ctx.unique_name("sim2real-wroute-")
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

    # Each leg's HTTP target points at an HTTP API of the check's own; no request is routed.
    endpoints = {}
    for leg in ("blueservice", "greenservice"):
        api = apigw.create_api(
            Name=ctx.unique_name("sim2real-wroute-"), ProtocolType="HTTP", Tags={"sim2real": CHECK}
        )
        ctx.on_cleanup(_teardown(lambda a=api["ApiId"]: apigw.delete_api(ApiId=a), "NotFoundException"))
        endpoints[leg] = api["ApiEndpoint"]

    gateway_id = control.create_gateway(
        name=ctx.unique_name("sim2real-wroute-"), roleArn=role_arn, authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["gatewayId"]
    ctx.on_cleanup(lambda: _gone(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
    ))
    assert re.fullmatch(r"([0-9a-z][-]?){1,100}-[0-9a-z]{10}", gateway_id), (
        f"gateway id {gateway_id!r} is not of the documented form"
    )
    ready = _until_settled(lambda: control.get_gateway(gatewayIdentifier=gateway_id))
    assert ready["status"] == "READY", f"gateway ended {ready['status']!r}, expected READY"

    for leg, endpoint in endpoints.items():
        tid = control.create_gateway_target(
            gatewayIdentifier=gateway_id,
            name=leg,
            targetConfiguration={"http": {"passthrough": {
                "endpoint": endpoint, "protocolType": "CUSTOM",
            }}},
        )["targetId"]
        ctx.on_cleanup(lambda t=tid: _gone(
            lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
            lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
        ))
        assert re.fullmatch(r"[0-9a-zA-Z]{10}", tid), (
            f"target id {tid!r} for {leg!r} is not ten alphanumerics"
        )
        state = _until_settled(
            lambda t=tid: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t)
        )
        assert state["status"] == "READY", f"target {leg!r} ended {state['status']!r}"
    _until_settled(lambda: control.get_gateway(gatewayIdentifier=gateway_id))

    rule_id = control.create_gateway_rule(
        gatewayIdentifier=gateway_id, priority=500, actions=_split(99, 1),
    )["ruleId"]
    ctx.on_cleanup(_teardown(
        lambda: control.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", rule_id), (
        f"rule id {rule_id!r} is not a UUID"
    )
    rule = _until_settled(lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id))
    assert rule["status"] == "ACTIVE", f"99/1 rule ended {rule['status']!r}, expected ACTIVE"
    legs = {
        e["name"]: (e["targetName"], e["weight"])
        for e in rule["actions"][0]["routeToTarget"]["weightedRoute"]["trafficSplit"]
    }
    want_legs = {"blue-leg": ("blueservice", 99), "green-leg": ("greenservice", 1)}
    assert legs == want_legs, f"stored split is {legs!r}, expected {want_legs!r}"

    over = _rejection(lambda: control.create_gateway_rule(
        gatewayIdentifier=gateway_id, priority=600, actions=_split(100, 1),
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value '100' at "
        "'actions.1.member.routeToTarget.weightedRoute.trafficSplit.1.member.weight' failed to "
        "satisfy constraint: Member must have value less than or equal to 99",
    )
    assert over == want, f"a weight of 100 answered {over!r}, expected {want!r}"

    ids = _listed_rule_ids(control, gateway_id)
    assert ids == {rule_id}, f"gateway lists {len(ids)} rule(s), expected only the 99/1 rule"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
