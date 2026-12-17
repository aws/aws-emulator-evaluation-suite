"""create-gateway-rule-four-fallback-errors-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-rule-four-fallback-errors-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_IN_PROGRESS = ("CREATING", "UPDATING", "SYNCHRONIZING")


def _undo(fn, *gone_codes):
    """Wrap ``fn`` as a cleanup that tolerates only the resource's own not-found codes."""

    def cleanup() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _await_settled(get, budget_s: float = 300.0) -> dict:
    """Read ``get()`` every 2 s until its status is no longer in progress; raise at the deadline."""
    stop = time.monotonic() + budget_s
    while True:
        seen = get()
        if seen["status"] not in _IN_PROGRESS:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"still {seen['status']!r} after {budget_s}s")
        time.sleep(2)


def _remove(delete, get, budget_s: float = 300.0) -> None:
    """Issue ``delete()`` and wait until ``get()`` reports ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            get()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"delete accepted but resource still readable after {budget_s}s")
        time.sleep(2)


def _refused(call):
    """Return (code, message) of the refusal ``call`` meets; raise when it is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"call was accepted where a refusal was expected: {answer!r}")


def _fallback_route(target: str, errors: list) -> list:
    return [{"routeToTarget": {"staticRoute": {
        "targetName": target,
        "model": "amazon.nova-micro-v1:0",
        "fallback": {
            "triggerOn": {"errors": errors},
            "targetFallback": [{"targetName": target, "model": "amazon.nova-lite-v1:0"}],
        },
    }}}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """fallback.triggerOn.errors holds at most 3 entries: a fourth is refused by its length bound.
    The three-entry request is graded only through the later inference-target refusal it meets on
    an HTTP target; no request carrying a fallback is accepted here.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-rules.html
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")
    http_apis = ctx.client("apigatewayv2")

    role = ctx.unique_name("sim2real-gwfb-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    # A stageless HTTP API answers no route; it only supplies an endpoint the check owns.
    endpoint_api = http_apis.create_api(
        Name=ctx.unique_name("sim2real-gwfb-"), ProtocolType="HTTP", Tags={"sim2real": "true"}
    )
    endpoint_api_id = endpoint_api["ApiId"]
    ctx.on_cleanup(_undo(lambda: http_apis.delete_api(ApiId=endpoint_api_id), "NotFoundException"))

    gw_name = "".join(ch for ch in ctx.unique_name("sim2real-gwfb-") if ch.isalnum() or ch == "-")
    gw = control.create_gateway(
        name=gw_name[:48], roleArn=role_arn, authorizerType="AWS_IAM", tags={"sim2real": "true"}
    )["gatewayId"]
    ctx.on_cleanup(lambda: _remove(
        lambda: control.delete_gateway(gatewayIdentifier=gw),
        lambda: control.get_gateway(gatewayIdentifier=gw),
    ))
    ready = _await_settled(lambda: control.get_gateway(gatewayIdentifier=gw))
    assert ready["status"] == "READY", f"gateway ended {ready['status']!r}, expected READY"

    # A fixed name inside the check's own gateway keeps the echoed refusal free of run data.
    target = "routedest"
    tid = control.create_gateway_target(
        gatewayIdentifier=gw,
        name=target,
        targetConfiguration={"http": {"passthrough": {
            "endpoint": endpoint_api["ApiEndpoint"], "protocolType": "CUSTOM",
        }}},
    )["targetId"]
    ctx.on_cleanup(lambda: _remove(
        lambda: control.delete_gateway_target(gatewayIdentifier=gw, targetId=tid),
        lambda: control.get_gateway_target(gatewayIdentifier=gw, targetId=tid),
    ))
    tgt = _await_settled(lambda: control.get_gateway_target(gatewayIdentifier=gw, targetId=tid))
    assert tgt["status"] == "READY", f"target ended {tgt['status']!r}, expected READY"
    _await_settled(lambda: control.get_gateway(gatewayIdentifier=gw))

    plain = control.create_gateway_rule(
        gatewayIdentifier=gw, priority=10,
        actions=[{"routeToTarget": {"staticRoute": {"targetName": target}}}],
    )
    plain_id = plain["ruleId"]
    ctx.on_cleanup(_undo(
        lambda: control.delete_gateway_rule(gatewayIdentifier=gw, ruleId=plain_id),
        "ResourceNotFoundException",
    ))
    stored = _await_settled(lambda: control.get_gateway_rule(gatewayIdentifier=gw, ruleId=plain_id))
    assert stored["status"] == "ACTIVE", f"plain route rule ended {stored['status']!r}"

    four = ["CONNECTION_ERROR", "FIRST_BYTE_TIMEOUT", "UNROUTABLE", "CONNECTION_ERROR"]
    over = _refused(lambda: control.create_gateway_rule(
        gatewayIdentifier=gw, priority=20, actions=_fallback_route(target, four),
    ))
    want_over = (
        "ValidationException",
        "1 validation error detected: Value '[CONNECTION_ERROR, FIRST_BYTE_TIMEOUT, UNROUTABLE, "
        "CONNECTION_ERROR]' at 'actions.1.member.routeToTarget.staticRoute.fallback.triggerOn.errors' "
        "failed to satisfy constraint: Member must have length less than or equal to 3",
    )
    assert over == want_over, f"four trigger errors answered {over!r}, expected {want_over!r}"

    at_limit = _refused(lambda: control.create_gateway_rule(
        gatewayIdentifier=gw, priority=30, actions=_fallback_route(target, four[:3]),
    ))
    want_at_limit = (
        "ValidationException",
        "routeToTarget model and fallback are only supported for inference targets, "
        "but target 'routedest' has protocol type 'HTTP'",
    )
    assert at_limit == want_at_limit, (
        f"three trigger errors answered {at_limit!r}, expected {want_at_limit!r}"
    )

    priorities = [r["priority"] for r in control.list_gateway_rules(gatewayIdentifier=gw)["gatewayRules"]]
    assert priorities == [10], f"gateway lists rule priorities {priorities!r}, expected only [10]"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
