"""gateway-rule-bundle-split-weight-1-stored-0-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-rule-bundle-split-weight-1-stored-0-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_TRANSIENT = frozenset({"CREATING", "UPDATING", "SYNCHRONIZING"})
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _steady(read, budget_s: float = 300.0) -> dict:
    """Return ``read()`` once its status is no longer transient; raise after ``budget_s``."""
    end = time.monotonic() + budget_s
    while True:
        now = read()
        if now["status"] not in _TRANSIENT:
            return now
        if time.monotonic() > end:
            raise AssertionError(f"status stayed {now['status']!r} for {budget_s}s")
        time.sleep(2)


def _drop_gateway(control, gateway_id: str, budget_s: float = 300.0) -> None:
    """Delete the gateway and wait until GetGateway answers ResourceNotFoundException."""
    try:
        control.delete_gateway(gatewayIdentifier=gateway_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    end = time.monotonic() + budget_s
    while True:
        try:
            control.get_gateway(gatewayIdentifier=gateway_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"gateway still readable {budget_s}s after its delete")
        time.sleep(2)


def _refused_with(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"accepted where a refusal was expected: {answer!r}")


def _override(bundle_arn: str, first: tuple, second: tuple) -> list:
    """A weighted bundle override: each leg is (version id, weight)."""
    return [{"configurationBundle": {"weightedOverride": {"trafficSplit": [
        {"name": "baseline", "weight": first[1],
         "configurationBundle": {"bundleArn": bundle_arn, "bundleVersion": first[0]}},
        {"name": "candidate", "weight": second[1],
         "configurationBundle": {"bundleArn": bundle_arn, "bundleVersion": second[0]}},
    ]}}}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A weighted bundle override stores a 1/99 split of two bundle versions at the range's lower
    end; a leg weighted 0 is refused by the 1-to-99 bound and creates no rule.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-rules.html
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-bsplit-")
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

    bundle_name = ctx.unique_name("sim2real_bsplit_").replace("-", "_")
    made = control.create_configuration_bundle(
        bundleName=bundle_name,
        components={"tone": {"configuration": {"register": "plain"}}},
        commitMessage="first version",
        tags={"sim2real": CHECK},
    )
    bundle_id, bundle_arn, v_one = made["bundleId"], made["bundleArn"], made["versionId"]
    ctx.on_cleanup(_teardown(
        lambda: control.delete_configuration_bundle(bundleId=bundle_id), "ResourceNotFoundException",
    ))
    assert re.fullmatch(
        rf"arn:[^:]+:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:"
        rf"configuration-bundle/{re.escape(bundle_id)}",
        bundle_arn,
    ), f"bundle ARN {bundle_arn!r} does not name bundle {bundle_id!r} in this account and Region"
    v_two = control.update_configuration_bundle(
        bundleId=bundle_id,
        parentVersionIds=[v_one],
        components={"tone": {"configuration": {"register": "brief"}}},
        commitMessage="second version",
    )["versionId"]
    assert re.fullmatch(_UUID, v_one) and re.fullmatch(_UUID, v_two) and v_one != v_two, (
        f"bundle versions {v_one!r} and {v_two!r} are not two distinct UUIDs"
    )

    gateway_id = control.create_gateway(
        name=ctx.unique_name("sim2real-bsplit-"), roleArn=role_arn, authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(control, gateway_id))
    assert re.fullmatch(r"([0-9a-z][-]?){1,100}-[0-9a-z]{10}", gateway_id), (
        f"gateway id {gateway_id!r} is not in the documented form"
    )
    gw = _steady(lambda: control.get_gateway(gatewayIdentifier=gateway_id))
    assert gw["status"] == "READY", f"gateway settled {gw['status']!r}, expected READY"

    rule_id = control.create_gateway_rule(
        gatewayIdentifier=gateway_id, priority=1000, actions=_override(bundle_arn, (v_one, 1), (v_two, 99)),
    )["ruleId"]
    ctx.on_cleanup(_teardown(
        lambda: control.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(_UUID, rule_id), f"rule id {rule_id!r} is not a UUID"
    rule = _steady(lambda: control.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_id))
    assert rule["status"] == "ACTIVE", f"1/99 override rule settled {rule['status']!r}"
    split = {
        leg["name"]: (leg["configurationBundle"]["bundleVersion"], leg["weight"])
        for leg in rule["actions"][0]["configurationBundle"]["weightedOverride"]["trafficSplit"]
    }
    assert split == {"baseline": (v_one, 1), "candidate": (v_two, 99)}, (
        f"stored override split is {split!r}, expected baseline at 1 and candidate at 99"
    )

    # The SDK enforces the lower bound locally; this client lets the service answer for it.
    unchecked = ctx.client("bedrock-agentcore-control", config=Config(parameter_validation=False))
    under = _refused_with(lambda: unchecked.create_gateway_rule(
        gatewayIdentifier=gateway_id, priority=2000, actions=_override(bundle_arn, (v_one, 0), (v_two, 99)),
    ))
    expected = (
        "ValidationException",
        "1 validation error detected: Value '0' at "
        "'actions.1.member.configurationBundle.weightedOverride.trafficSplit.1.member.weight' "
        "failed to satisfy constraint: Member must have value greater than or equal to 1",
    )
    assert under == expected, f"a weight of 0 answered {under!r}, expected {expected!r}"

    rules = control.list_gateway_rules(gatewayIdentifier=gateway_id)
    assert "nextToken" not in rules, "a gateway holding one rule returned a second page"
    priorities = sorted(r["priority"] for r in rules["gatewayRules"])
    assert priorities == [1000], f"gateway lists priorities {priorities!r}, expected only [1000]"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
