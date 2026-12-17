"""create-gateway-rule-eleven-fallback-status-codes-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-rule-eleven-fallback-status-codes-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_PENDING = ("CREATING", "UPDATING", "SYNCHRONIZING")
# Ten distinct status-code patterns, then an eleventh that pushes the list past its bound.
_TEN = ["400", "408", "409", "429", "4XX", "500", "502", "503", "504", "5XX"]
_ELEVENTH = "403"


def _tolerant(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already removed."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _wait_out(read, label: str, cap_s: float = 300.0) -> dict:
    """Return ``read()`` once its status is no longer pending; raise past ``cap_s``."""
    stop = time.monotonic() + cap_s
    while True:
        now = read()
        if now["status"] not in _PENDING:
            return now
        if time.monotonic() > stop:
            raise AssertionError(f"{label} remained {now['status']!r} for {cap_s}s")
        time.sleep(2)


def _gone(delete, read, label: str, cap_s: float = 300.0) -> None:
    """Delete once, then read until ResourceNotFoundException so dependants go after it."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + cap_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{label} could still be read {cap_s}s after deletion")
        time.sleep(2)


def _refused_with(call) -> tuple:
    """(code, message) from the ClientError ``call`` raises; success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _while_role_settles(create, attempts: int = 8):
    """Retry ``create`` while IAM has not yet made the new gateway role usable."""
    for attempt in range(attempts):
        try:
            return create()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _trust_in_force(ctx, role_arn: str) -> None:
    """Assume the new role until IAM honours its trust policy, so the gateway's assume succeeds."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-probe", DurationSeconds=900)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))
    time.sleep(10)  # fixed-wait: IAM publishes no state that says every endpoint holds the trust


def _fallback_action(codes: list) -> list:
    return [{"routeToTarget": {"staticRoute": {
        "targetName": "primary",
        "fallback": {
            "triggerOn": {"statusCodes": codes},
            "targetFallback": [{"targetName": "standby"}],
        },
    }}}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A fallback's triggerOn.statusCodes holds 1 to 10 patterns: ten are stored on the rule as sent,
    and an eleventh is refused by the list's length bound with no second rule created.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-rules.html
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    role_name = ctx.unique_name("sim2real-fbcodes-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }, {
        # The account itself may assume the role, so the check can observe the trust in force.
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerant(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    # Discovery only: the gateway reads which models the connector serves and never runs one.
    read_only = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["bedrock-mantle:Get*", "bedrock-mantle:List*"], "Resource": "*",
    }]}
    iam.put_role_policy(
        RoleName=role_name, PolicyName="discover", PolicyDocument=json.dumps(read_only)
    )
    ctx.on_cleanup(_tolerant(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="discover"), "NoSuchEntity"
    ))

    _trust_in_force(ctx, role_arn)

    gw_name = re.sub(r"[^0-9a-z-]", "", ctx.unique_name("sim2real-fbcodes-").lower())[:48].rstrip("-")
    gateway_id = _while_role_settles(lambda: control.create_gateway(
        name=gw_name, roleArn=role_arn, protocolType="MCP", authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    ))["gatewayId"]
    ctx.on_cleanup(lambda: _gone(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id), "the gateway",
    ))
    assert re.fullmatch(re.escape(gw_name) + r"-[0-9a-z]{10}", gateway_id), (
        f"gateway id of {len(gateway_id)} characters is not the sent name plus a 10-character suffix"
    )
    gw = _wait_out(lambda: control.get_gateway(gatewayIdentifier=gateway_id), "the gateway")
    assert gw["status"] == "READY", f"the gateway settled {gw['status']!r}, expected 'READY'"

    # Target names are scoped to the check's own gateway, so fixed names keep messages run-free.
    for name in ("primary", "standby"):
        target_id = _while_role_settles(lambda name=name: control.create_gateway_target(
            gatewayIdentifier=gateway_id, name=name,
            targetConfiguration={"inference": {"connector": {"source": {"connectorId": "bedrock-mantle"}}}},
            credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
        ))["targetId"]
        ctx.on_cleanup(lambda tid=target_id: _gone(
            lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
            lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
            "an inference target",
        ))
        assert re.fullmatch(r"[0-9A-Z]{10}", target_id), f"target id {target_id!r} is not 10 characters"
        tgt = _wait_out(lambda tid=target_id: control.get_gateway_target(
            gatewayIdentifier=gateway_id, targetId=tid), f"target {name}")
        assert tgt["status"] == "READY", (
            f"target {name} settled {tgt['status']!r}, expected 'READY': {tgt.get('statusReasons')!r}"
        )
    _wait_out(lambda: control.get_gateway(gatewayIdentifier=gateway_id), "the gateway")

    made = control.create_gateway_rule(
        gatewayIdentifier=gateway_id, priority=500, actions=_fallback_action(_TEN),
    )
    rule_id = made["ruleId"]
    ctx.on_cleanup(_tolerant(
        lambda: control.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", rule_id), (
        f"rule id {rule_id!r} is not a lower-case UUID"
    )
    kept = _wait_out(
        lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id), "the rule"
    )
    assert kept["status"] == "ACTIVE", f"the ten-code rule settled {kept['status']!r}"
    codes = kept["actions"][0]["routeToTarget"]["staticRoute"]["fallback"]["triggerOn"]["statusCodes"]
    assert sorted(codes) == sorted(_TEN), f"GetGatewayRule returned codes {codes!r}, expected {_TEN!r}"

    eleven = _TEN + [_ELEVENTH]
    got = _refused_with(lambda: control.create_gateway_rule(
        gatewayIdentifier=gateway_id, priority=600, actions=_fallback_action(eleven),
    ))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '[{', '.join(eleven)}]' at "
        "'actions.1.member.routeToTarget.staticRoute.fallback.triggerOn.statusCodes' "
        "failed to satisfy constraint: Member must have length less than or equal to 10",
    )
    assert got == want, f"eleven status codes answered {got!r}, expected {want!r}"

    page = control.list_gateway_rules(gatewayIdentifier=gateway_id)
    listed = [r["ruleId"] for r in page["gatewayRules"]]
    assert listed == [rule_id] and not page.get("nextToken"), (
        f"the gateway lists {len(listed)} rule(s); expected only the ten-code rule"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
