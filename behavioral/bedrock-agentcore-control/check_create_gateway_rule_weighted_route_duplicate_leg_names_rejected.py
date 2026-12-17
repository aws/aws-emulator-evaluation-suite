"""create-gateway-rule-weighted-route-duplicate-leg-names-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-rule-weighted-route-duplicate-leg-names-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_BUSY = ("CREATING", "UPDATING", "SYNCHRONIZING")
# Target names live inside the check's own uniquely named gateway, so fixed names cannot collide.
_LEGS = ("bluepool", "greenpool")


def _forgiving(undo, *absent_codes):
    """Cleanup that runs ``undo`` and treats only the listed not-found codes as already done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _settle(read, what: str, limit_s: float = 300.0) -> dict:
    """Poll ``read()`` until its status leaves the busy set; raise once ``limit_s`` passes."""
    end = time.monotonic() + limit_s
    while True:
        seen = read()
        if seen["status"] not in _BUSY:
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{what} still {seen['status']!r} after {limit_s}s")
        time.sleep(2)


def _delete_until_gone(delete, read, what: str, limit_s: float = 300.0) -> None:
    """Send ``delete()`` once, then poll ``read()`` until it answers ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    end = time.monotonic() + limit_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"{what} still readable {limit_s}s after its delete")
        time.sleep(2)


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; an accepted call raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted where a refusal was expected: {answer!r}")


def _split(*names: str) -> list:
    """Two weighted-route legs, one per target, carrying the given split entry names."""
    return [
        {"name": n, "weight": 50, "targetName": _LEGS[i]}
        for i, n in enumerate(names)
    ]


def _rule_ids(control, gateway_id: str) -> list:
    ids, token = [], None
    while True:
        page = control.list_gateway_rules(
            gatewayIdentifier=gateway_id, **({"nextToken": token} if token else {})
        )
        ids.extend(r["ruleId"] for r in page["gatewayRules"])
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Weighted-route split entry names are unique within a rule: two legs both named canary are
    refused with nothing stored, and the same legs named canary and steady are accepted.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-rules.html
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")
    apis = ctx.client("apigatewayv2")

    role_name = ctx.unique_name("sim2real-wsplit-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_forgiving(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    # An HTTP API with no stage serves nothing; it only gives the targets an endpoint the check owns.
    api = apis.create_api(
        Name=ctx.unique_name("sim2real-wsplit-"), ProtocolType="HTTP", Tags={"sim2real": CHECK}
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_forgiving(lambda: apis.delete_api(ApiId=api_id), "NotFoundException"))

    gw_name = re.sub(r"[^0-9a-z-]", "", ctx.unique_name("sim2real-wsplit-").lower())[:48].rstrip("-")
    gateway_id = control.create_gateway(
        name=gw_name, roleArn=role_arn, authorizerType="AWS_IAM", tags={"sim2real": CHECK}
    )["gatewayId"]
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id), "the gateway",
    ))
    assert re.fullmatch(re.escape(gw_name) + r"-[0-9a-z]{10}", gateway_id), (
        f"gateway id of {len(gateway_id)} characters is not the sent name plus a 10-character suffix"
    )
    gw = _settle(lambda: control.get_gateway(gatewayIdentifier=gateway_id), "the gateway")
    assert gw["status"] == "READY", f"the gateway settled {gw['status']!r}, expected 'READY'"

    for leg in _LEGS:
        target_id = control.create_gateway_target(
            gatewayIdentifier=gateway_id, name=leg,
            targetConfiguration={"http": {"passthrough": {
                "endpoint": api["ApiEndpoint"], "protocolType": "CUSTOM",
            }}},
        )["targetId"]
        ctx.on_cleanup(lambda tid=target_id: _delete_until_gone(
            lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
            lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
            "a gateway target",
        ))
        assert re.fullmatch(r"[0-9A-Z]{10}", target_id), f"target id {target_id!r} is not 10 characters"
        tgt = _settle(lambda tid=target_id: control.get_gateway_target(
            gatewayIdentifier=gateway_id, targetId=tid), f"target {leg}")
        assert tgt["status"] == "READY", f"target {leg} settled {tgt['status']!r}, expected 'READY'"
    _settle(lambda: control.get_gateway(gatewayIdentifier=gateway_id), "the gateway")

    twin = "canary"
    got = _refusal(lambda: control.create_gateway_rule(
        gatewayIdentifier=gateway_id, priority=100,
        actions=[{"routeToTarget": {"weightedRoute": {"trafficSplit": _split(twin, twin)}}}],
    ))
    want = ("ValidationException", f"Duplicate trafficSplit entry name: {twin}")
    assert got == want, f"two legs named canary answered {got!r}, expected {want!r}"
    assert _rule_ids(control, gateway_id) == [], "the refused split left a rule on the gateway"

    distinct = _split("canary", "steady")
    made = control.create_gateway_rule(
        gatewayIdentifier=gateway_id, priority=100,
        actions=[{"routeToTarget": {"weightedRoute": {"trafficSplit": distinct}}}],
    )
    rule_id = made["ruleId"]
    ctx.on_cleanup(_forgiving(
        lambda: control.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", rule_id), (
        f"rule id {rule_id!r} is not a lower-case UUID"
    )
    stored = _settle(
        lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id), "the rule"
    )
    assert stored["status"] == "ACTIVE", f"the distinct-name rule settled {stored['status']!r}"
    pairs = sorted(
        (x["name"], x["targetName"])
        for x in stored["actions"][0]["routeToTarget"]["weightedRoute"]["trafficSplit"]
    )
    assert pairs == [("canary", _LEGS[0]), ("steady", _LEGS[1])], f"GetGatewayRule returned legs {pairs!r}"

    listed = _rule_ids(control, gateway_id)
    assert listed == [rule_id], f"the gateway lists {len(listed)} rule(s); expected only the accepted rule"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
