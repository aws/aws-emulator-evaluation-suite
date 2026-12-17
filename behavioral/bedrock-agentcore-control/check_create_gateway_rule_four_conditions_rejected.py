"""create-gateway-rule-four-conditions-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-rule-four-conditions-rejected"
GROUP = "limits"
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


def _listed(control, gateway_id):
    pages = control.get_paginator("list_gateway_rules").paginate(gatewayIdentifier=gateway_id)
    return [r for page in pages for r in page["gatewayRules"]]


def _model_conditions(count):
    return [{"matchModels": {"anyOf": [{"value": f"examplemodel{n}*", "operator": "StringLike"}]}}
            for n in range(count)]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGatewayRule accepts at most three conditions: four are refused and add no rule, while
    the same request with three conditions creates a rule that reads back all three.
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    role_name = ctx.unique_name("sim2real-gwcond-role-")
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
        name=ctx.unique_name("sim2real-gwcond-"),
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
        bundleName=ctx.unique_name("sim2real_condbundle_"),
        components={"conditionalComponent": {"configuration": {"route": "models"}}},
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

    try:
        stray = control.create_gateway_rule(
            gatewayIdentifier=gateway_id, priority=900, conditions=_model_conditions(4), actions=actions,
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        stray_id = stray["ruleId"]
        ctx.on_cleanup(_remove(
            lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=stray_id)["status"],
            lambda: control.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=stray_id),
            what="rule created with four conditions",
        ))
        raise AssertionError(f"a rule with four conditions was accepted: {stray!r}")
    code, message = got
    assert code == "ValidationException", f"four conditions answered {code!r}, expected ValidationException"
    # Between these two ends AWS echoes the submitted list in its own rendering, which is not graded.
    assert message.startswith("1 validation error detected: Value '["), (
        f"the refusal is not a single validation error on a submitted value: {message!r}"
    )
    assert message.endswith(
        "]' at 'conditions' failed to satisfy constraint: Member must have length less than or equal to 3"
    ), f"the refusal does not name conditions and the limit of 3: {message!r}"

    assert _listed(control, gateway_id) == [], "the refused create left a rule on the gateway"

    rule_id = control.create_gateway_rule(
        gatewayIdentifier=gateway_id, priority=900, conditions=_model_conditions(3), actions=actions,
    )["ruleId"]
    ctx.on_cleanup(_remove(
        lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id)["status"],
        lambda: control.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id),
        what="gateway rule",
    ))
    assert _RULE_ID.match(rule_id), f"CreateGatewayRule returned a ruleId of {len(rule_id)} chars that is not a lowercase UUID"
    rule = _wait_for(
        lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id),
        lambda r: r["status"] in ("ACTIVE", "FAILED"),
        what="rule ACTIVE",
    )
    assert rule["status"] == "ACTIVE", f"the three-condition rule settled at {rule['status']!r}"
    models = [[e["value"] for e in c["matchModels"]["anyOf"]] for c in rule["conditions"]]
    assert models == [["examplemodel0*"], ["examplemodel1*"], ["examplemodel2*"]], (
        f"the rule reads back conditions {models!r}, expected the three model conditions in order"
    )
    assert [r["ruleId"] for r in _listed(control, gateway_id)] == [rule_id], (
        "the gateway does not list exactly the three-condition rule"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
