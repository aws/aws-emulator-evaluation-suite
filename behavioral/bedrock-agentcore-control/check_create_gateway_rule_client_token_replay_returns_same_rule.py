"""create-gateway-rule-client-token-replay-returns-same-rule."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-rule-client-token-replay-returns-same-rule"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]

_GONE = "ResourceNotFoundException"
_GATEWAY_ID = re.compile(r"^([0-9a-z][-]?){1,100}-[0-9a-z]{10}$")
_RULE_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _wait_for(read, done, *, what, budget_s=240.0):
    """Re-read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _remove(read, delete, *, what, budget_s=300.0):
    """A teardown that deletes once the resource leaves a transitional state, then waits for not-found."""

    def undo() -> None:
        deadline = time.monotonic() + budget_s
        requested = False
        while True:
            try:
                status = read()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == _GONE:
                    return
                raise
            if not requested and status not in ("CREATING", "UPDATING", "DELETING"):
                try:
                    delete()
                except ClientError as exc:
                    if exc.response["Error"]["Code"] == _GONE:
                        return
                    raise
                requested = True
            if time.monotonic() > deadline:
                raise AssertionError(f"teardown: {what} still present after {budget_s}s ({status!r})")
            time.sleep(2.0)

    return undo


def _rule_ids(control, gateway_id):
    pages = control.get_paginator("list_gateway_rules").paginate(gatewayIdentifier=gateway_id)
    return sorted(r["ruleId"] for page in pages for r in page["gatewayRules"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreateGatewayRule with the same clientToken and identical parameters returns the
    first rule's id and leaves exactly one rule on the gateway, so a retried create adds nothing.
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    role_name = ctx.unique_name("sim2real-gwtok-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))

    gateway_id = control.create_gateway(
        name=ctx.unique_name("sim2real-gwtok-"),
        roleArn=role_arn,
        authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["gatewayId"]
    ctx.on_cleanup(_remove(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        what="gateway",
    ))
    assert _GATEWAY_ID.match(gateway_id), f"CreateGateway returned a gatewayId of {len(gateway_id)} chars outside the documented pattern"
    gateway = _wait_for(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
        lambda g: g["status"] in ("READY", "FAILED"),
        what="gateway READY",
    )
    assert gateway["status"] == "READY", f"gateway settled at {gateway['status']!r}, expected READY"

    bundle = control.create_configuration_bundle(
        bundleName=ctx.unique_name("sim2real_tokbundle_"),
        components={"replayComponent": {"configuration": {"mode": "replay"}}},
        tags={"sim2real": CHECK},
    )
    bundle_id = bundle["bundleId"]
    ctx.on_cleanup(_remove(
        lambda: control.get_configuration_bundle(bundleId=bundle_id)["bundleId"],
        lambda: control.delete_configuration_bundle(bundleId=bundle_id),
        what="configuration bundle",
    ))

    token = f"{ctx.unique_name('sim2real-replay-')}-same-token-twice"
    request = {
        "gatewayIdentifier": gateway_id,
        "clientToken": token,
        "priority": 4242,
        "description": "rule created under one client token",
        "actions": [{"configurationBundle": {"staticOverride": {
            "bundleArn": bundle["bundleArn"], "bundleVersion": bundle["versionId"],
        }}}],
    }

    first = control.create_gateway_rule(**request)
    rule_id = first["ruleId"]
    ctx.on_cleanup(_remove(
        lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id)["status"],
        lambda: control.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id),
        what="gateway rule",
    ))
    assert _RULE_ID.match(rule_id), f"CreateGatewayRule returned a ruleId of {len(rule_id)} chars that is not a lowercase UUID"

    second = control.create_gateway_rule(**request)
    if second["ruleId"] != rule_id:
        extra = second["ruleId"]
        ctx.on_cleanup(_remove(
            lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=extra)["status"],
            lambda: control.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=extra),
            what="second gateway rule",
        ))
    assert second["ruleId"] == rule_id, (
        f"the replayed create minted a second rule (ids differ: {len(second['ruleId'])}-char id "
        "returned where the first id was expected)"
    )
    assert second["priority"] == 4242, f"the replay answered priority {second['priority']!r}, expected 4242"

    active = _wait_for(
        lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id),
        lambda r: r["status"] == "ACTIVE",
        what="rule ACTIVE",
    )
    assert active["priority"] == 4242, f"GetGatewayRule priority is {active['priority']!r}, expected 4242"
    assert active["description"] == request["description"], (
        f"GetGatewayRule description is {active.get('description')!r}, expected {request['description']!r}"
    )

    listed = _rule_ids(control, gateway_id)
    assert listed == [rule_id], (
        f"ListGatewayRules shows {len(listed)} rule(s) on the gateway after two creates with one token; "
        "expected exactly the first rule"
    )

    third = control.create_gateway_rule(**request)
    assert third["ruleId"] == rule_id, "a replay after the rule became ACTIVE returned a different rule id"
    listed_again = _rule_ids(control, gateway_id)
    assert listed_again == [rule_id], (
        f"ListGatewayRules shows {len(listed_again)} rule(s) after a replay of an ACTIVE rule, expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
