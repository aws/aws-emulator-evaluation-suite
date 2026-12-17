"""update-gateway-rule-under-another-gateway-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-gateway-rule-under-another-gateway-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_BUSY = ("CREATING", "UPDATING", "DELETING")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A gateway rule is addressed by its own gateway and rule id together: UpdateGatewayRule
    naming the right rule id under a second gateway is refused as not found and leaves the rule
    unchanged, while the same update under the owning gateway applies.
    """
    acc = ctx.client("bedrock-agentcore-control")
    role_arn = _service_role(ctx)

    home = _gateway(ctx, acc, role_arn)
    other = _gateway(ctx, acc, role_arn)
    for gw in (home, other):
        status = _settle(lambda g=gw: acc.get_gateway(gatewayIdentifier=g)["status"], f"gateway {gw}")
        assert status == "READY", f"gateway {gw!r} settled in {status!r}, expected READY"

    bundle = acc.create_configuration_bundle(
        bundleName=ctx.unique_name("sim2real_cbrule_"),
        components={"sim2realLimits": {"configuration": {"tier": "basic"}}},
        commitMessage="rule action payload",
        tags={"sim2real": CHECK},
    )
    bundle_id = bundle["bundleId"]
    ctx.on_cleanup(
        lambda: _retry_delete(lambda: acc.delete_configuration_bundle(bundleId=bundle_id))
    )

    rule_id = acc.create_gateway_rule(
        gatewayIdentifier=home,
        priority=100,
        actions=[{"configurationBundle": {"staticOverride": {
            "bundleArn": bundle["bundleArn"], "bundleVersion": bundle["versionId"]}}}],
    )["ruleId"]
    ctx.on_cleanup(lambda: _delete_rule(acc, home, rule_id))
    read = lambda: acc.get_gateway_rule(gatewayIdentifier=home, ruleId=rule_id)  # noqa: E731
    assert _settle(lambda: read()["status"], f"rule {rule_id}") == "ACTIVE", "the new rule never became ACTIVE"

    acc.update_gateway_rule(gatewayIdentifier=home, ruleId=rule_id, priority=150)
    control = _settle_rule(read)
    assert control["priority"] == 150, f"the update under its own gateway left priority {control['priority']!r}"

    got = _refusal(lambda: acc.update_gateway_rule(gatewayIdentifier=other, ruleId=rule_id, priority=250))
    want = ("ResourceNotFoundException", f"GatewayRule {rule_id} not found")
    assert got == want, f"UpdateGatewayRule under the other gateway answered {got!r}, expected {want!r}"

    unchanged = _settle_rule(read)
    assert unchanged["priority"] == 150, (
        f"the refused update still moved the rule's priority to {unchanged['priority']!r}, expected 150"
    )
    listed = [r["ruleId"] for p in acc.get_paginator("list_gateway_rules").paginate(gatewayIdentifier=other)
              for r in p["gatewayRules"]]
    assert rule_id not in listed, "the refused update attached the rule to the other gateway's listing"

    acc.update_gateway_rule(gatewayIdentifier=home, ruleId=rule_id, priority=250)
    moved = _settle_rule(read)
    assert moved["priority"] == 250, f"the same update under the owning gateway left priority {moved['priority']!r}"


def _service_role(ctx):
    """A role the AgentCore service may assume, with no permissions of its own."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gwrule-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _drop():
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop)
    iam.get_waiter("role_exists").wait(RoleName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 20})
    return arn


def _gateway(ctx, acc, role_arn):
    """Create an IAM-authorized gateway, retrying while a just-made role is not yet assumable."""
    name = ctx.unique_name("sim2real-gwrule-")
    for attempt in range(8):
        try:
            gw_id = acc.create_gateway(name=name, roleArn=role_arn, authorizerType="AWS_IAM",
                                       tags={"sim2real": CHECK})["gatewayId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(lambda: _delete_gateway(acc, gw_id))
    return gw_id


def _settle(status_of, what, budget_s=240.0):
    """The first status outside CREATING/UPDATING/DELETING."""
    deadline = time.monotonic() + budget_s
    while True:
        status = status_of()
        if status not in _BUSY:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {status!r} after {budget_s}s")
        time.sleep(2)


def _settle_rule(read):
    """The rule once it is no longer mid-update."""
    _settle(lambda: read()["status"], "gateway rule")
    return read()


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _retry_delete(delete, attempts=8):
    """Run ``delete`` until it lands or reports not-found, backing off on in-use refusals."""
    for attempt in range(attempts):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in ("ConflictException", "ValidationException") or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 15))


def _await_absent(read, what, budget_s=300.0):
    """Wait until ``read`` answers not-found."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {status!r} {budget_s}s after its delete")
        time.sleep(2)


def _delete_rule(acc, gw_id, rule_id):
    read = lambda: acc.get_gateway_rule(gatewayIdentifier=gw_id, ruleId=rule_id)  # noqa: E731
    _retry_delete(lambda: acc.delete_gateway_rule(gatewayIdentifier=gw_id, ruleId=rule_id))
    _await_absent(read, f"rule {rule_id}")


def _delete_gateway(acc, gw_id):
    read = lambda: acc.get_gateway(gatewayIdentifier=gw_id)  # noqa: E731
    _retry_delete(lambda: acc.delete_gateway(gatewayIdentifier=gw_id))
    _await_absent(read, f"gateway {gw_id}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
