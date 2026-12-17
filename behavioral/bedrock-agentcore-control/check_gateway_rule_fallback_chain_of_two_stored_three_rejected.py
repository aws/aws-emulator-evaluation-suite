"""gateway-rule-fallback-chain-of-two-stored-three-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-rule-fallback-chain-of-two-stored-three-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_BUSY = {"CREATING", "UPDATING", "SYNCHRONIZING"}
_PRIMARY, _SECOND, _THIRD = "mainprovider", "backupone", "backuptwo"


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


def _idle(read, budget_s: float = 300.0) -> dict:
    """Read every 2 s until the status is no longer busy; fail once ``budget_s`` passes."""
    cutoff = time.monotonic() + budget_s
    while True:
        snap = read()
        if snap["status"] not in _BUSY:
            return snap
        if time.monotonic() > cutoff:
            raise AssertionError(f"status still {snap['status']!r} at {budget_s}s")
        time.sleep(2)


def _remove(delete, read, budget_s: float = 300.0) -> None:
    """Delete and keep reading until the resource answers ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    cutoff = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > cutoff:
            raise AssertionError(f"resource still answers reads {budget_s}s after its delete")
        time.sleep(2)


def _error_of(call) -> tuple[str, str]:
    """(code, message) of the error raised by ``call``; raise when it succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where AWS refuses it: {answer!r}")


def _chain(*standbys: str) -> list:
    return [{"routeToTarget": {"staticRoute": {
        "targetName": _PRIMARY,
        "model": "assist-model",
        "fallback": {"targetFallback": [{"targetName": name} for name in standbys]},
    }}}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A model fallback chain holds at most two inference targets: a chain of two is stored in the
    order sent, not sorted, and a chain of three is refused by its length bound with no rule created.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-rules.html
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")
    apigw = ctx.client("apigatewayv2")

    role_name = ctx.unique_name("sim2real-fbchain-")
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

    # The inference targets need an HTTPS endpoint; the check's own HTTP API is it, and stays unused.
    api = apigw.create_api(
        Name=ctx.unique_name("sim2real-fbchain-"), ProtocolType="HTTP", Tags={"sim2real": CHECK}
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api(ApiId=api_id), "NotFoundException"))

    gateway_id = control.create_gateway(
        name=ctx.unique_name("sim2real-fbchain-"), roleArn=role_arn, authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["gatewayId"]
    ctx.on_cleanup(lambda: _remove(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
    ))
    assert re.fullmatch(r"([0-9a-z][-]?){1,100}-[0-9a-z]{10}", gateway_id), (
        f"gateway id {gateway_id!r} is not in the documented form"
    )
    gw = _idle(lambda: control.get_gateway(gatewayIdentifier=gateway_id))
    assert gw["status"] == "READY", f"gateway is {gw['status']!r}, expected READY"

    for name in (_PRIMARY, _SECOND, _THIRD):
        tid = control.create_gateway_target(
            gatewayIdentifier=gateway_id,
            name=name,
            targetConfiguration={"inference": {"provider": {
                "endpoint": api["ApiEndpoint"],
                "operations": [{"path": "/v1/messages", "models": [{"model": "assist-model"}]}],
            }}},
            credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
        )["targetId"]
        ctx.on_cleanup(lambda t=tid: _remove(
            lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
            lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
        ))
        assert re.fullmatch(r"[0-9a-zA-Z]{10}", tid), (
            f"target id {tid!r} for {name!r} is not ten alphanumerics"
        )
        tgt = _idle(lambda t=tid: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t))
        assert tgt["status"] == "READY", f"target {name!r} is {tgt['status']!r}, expected READY"
    _idle(lambda: control.get_gateway(gatewayIdentifier=gateway_id))

    rule_id = control.create_gateway_rule(
        gatewayIdentifier=gateway_id, priority=7, actions=_chain(_THIRD, _SECOND),
    )["ruleId"]
    ctx.on_cleanup(_teardown(
        lambda: control.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", rule_id), (
        f"rule id {rule_id!r} is not a UUID"
    )
    rule = _idle(lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id))
    assert rule["status"] == "ACTIVE", f"two-step chain rule is {rule['status']!r}, expected ACTIVE"
    order = [
        f["targetName"]
        for f in rule["actions"][0]["routeToTarget"]["staticRoute"]["fallback"]["targetFallback"]
    ]
    assert order == [_THIRD, _SECOND], f"stored fallback order is {order!r}"

    overlong = (_SECOND, _THIRD, _SECOND)
    three = _error_of(lambda: control.create_gateway_rule(
        gatewayIdentifier=gateway_id, priority=14, actions=_chain(*overlong),
    ))
    # The echoed list renders each entry with its sensitive target name masked.
    entry = (
        "FallbackTarget(targetName=*** REDACTED ***, model=null, triggerOn=null, "
        "firstByteTimeoutMilliseconds=null)"
    )
    want = (
        "ValidationException",
        f"1 validation error detected: Value '[{', '.join([entry] * len(overlong))}]' at "
        "'actions.1.member.routeToTarget.staticRoute.fallback.targetFallback' failed to satisfy "
        "constraint: Member must have length less than or equal to 2",
    )
    assert three == want, f"a chain of three answered {three!r}, expected {want!r}"

    seen, token = [], None
    while True:
        page = control.list_gateway_rules(
            gatewayIdentifier=gateway_id, **({"nextToken": token} if token else {})
        )
        seen.extend(r["ruleId"] for r in page["gatewayRules"])
        token = page.get("nextToken")
        if not token:
            break
    assert seen == [rule_id], f"gateway lists {len(seen)} rule(s), expected only the two-step chain"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
