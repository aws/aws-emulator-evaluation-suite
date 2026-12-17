"""create-gateway-rule-reused-client-token-returns-first-rule-unchanged."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-rule-reused-client-token-returns-first-rule-unchanged"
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateGatewayRule given a clientToken already used for a rule answers with that first rule
    even when the priority differs, creating nothing; the new priority under a fresh token is accepted.
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    role_name = ctx.unique_name("sim2real-gwmis-role-")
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
        name=ctx.unique_name("sim2real-gwmis-"),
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
        bundleName=ctx.unique_name("sim2real_misbundle_"),
        components={"mismatchComponent": {"configuration": {"mode": "mismatch"}}},
        tags={"sim2real": CHECK},
    )
    bundle_id = bundle["bundleId"]
    ctx.on_cleanup(_remove(
        lambda: control.get_configuration_bundle(bundleId=bundle_id)["bundleId"],
        lambda: control.delete_configuration_bundle(bundleId=bundle_id),
        what="configuration bundle",
    ))
    actions = [{"configurationBundle": {"staticOverride": {
        "bundleArn": bundle["bundleArn"], "bundleVersion": bundle["versionId"],
    }}}]

    token = f"{ctx.unique_name('sim2real-mismatch-')}-token-reused-later"
    first = control.create_gateway_rule(
        gatewayIdentifier=gateway_id, clientToken=token, priority=310, actions=actions,
    )
    rule_id = first["ruleId"]
    ctx.on_cleanup(_remove(
        lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id)["status"],
        lambda: control.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id),
        what="gateway rule",
    ))
    assert _RULE_ID.match(rule_id), f"CreateGatewayRule returned a ruleId of {len(rule_id)} chars that is not a lowercase UUID"
    _wait_for(
        lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id),
        lambda r: r["status"] == "ACTIVE",
        what="rule ACTIVE",
    )

    replay = control.create_gateway_rule(
        gatewayIdentifier=gateway_id, clientToken=token, priority=320, actions=actions,
    )
    if replay["ruleId"] != rule_id:
        stray = replay["ruleId"]
        ctx.on_cleanup(_remove(
            lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=stray)["status"],
            lambda: control.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=stray),
            what="rule minted by the reused token",
        ))
    assert replay["ruleId"] == rule_id, "the reused token minted a new rule instead of answering with the first"
    assert replay["priority"] == 310, (
        f"the reused-token answer carries priority {replay['priority']!r}, expected the first rule's 310"
    )

    kept = control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id)
    assert kept["priority"] == 310, f"the first rule now reads priority {kept['priority']!r}, expected 310"

    rules = [r for page in control.get_paginator("list_gateway_rules").paginate(gatewayIdentifier=gateway_id)
             for r in page["gatewayRules"]]
    assert [(r["ruleId"] == rule_id, r["priority"]) for r in rules] == [(True, 310)], (
        f"after the reused-token create the gateway lists {[(r['priority']) for r in rules]!r} priorities, "
        "expected only the first rule at 310"
    )

    control_rule = control.create_gateway_rule(
        gatewayIdentifier=gateway_id,
        clientToken=f"{ctx.unique_name('sim2real-fresh-')}-token-never-used",
        priority=320,
        actions=actions,
    )
    control_id = control_rule["ruleId"]
    ctx.on_cleanup(_remove(
        lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=control_id)["status"],
        lambda: control.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=control_id),
        what="control gateway rule",
    ))
    assert _RULE_ID.match(control_id), (
        f"the fresh-token create returned a ruleId of {len(control_id)} chars that is not a lowercase UUID"
    )
    assert control_id != rule_id, "a fresh token returned the existing rule instead of creating one"
    landed = _wait_for(
        lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=control_id),
        lambda r: r["status"] == "ACTIVE",
        what="control rule ACTIVE",
    )
    assert landed["priority"] == 320, f"the control rule reads priority {landed['priority']!r}, expected 320"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
